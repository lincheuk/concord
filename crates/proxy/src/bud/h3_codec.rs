use std::sync::OnceLock;

use super::mask::{get_varint, put_varint};

pub(crate) const FRAME_DATA: u64 = 0x00;
pub(crate) const FRAME_HEADERS: u64 = 0x01;
pub(crate) const FRAME_SETTINGS: u64 = 0x04;
pub(crate) const FRAME_PUSH_PROMISE: u64 = 0x05;

pub(crate) const H3_FRAME_ERROR: u32 = 0x0106;
pub(crate) const H3_EXCESSIVE_LOAD: u32 = 0x0107;
pub(crate) const H3_SETTINGS_ERROR: u32 = 0x0109;
pub(crate) const H3_MESSAGE_ERROR: u32 = 0x010e;
pub(crate) const QPACK_DECOMPRESSION_FAILED: u32 = 0x0200;

pub(crate) const MAX_FIELDS: usize = 64;
pub(crate) const MAX_FIELD_SECTION: usize = 16 << 10;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Fault {
    Connection(u32),
    Stream(u32),
}

pub(crate) fn frame_header(frame_type: u64, len: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    put_varint(&mut out, frame_type);
    put_varint(&mut out, len);
    out
}

pub(crate) fn settings_frame(pairs: &[(u64, u64)]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(pairs.len() * 4);
    for &(id, val) in pairs {
        put_varint(&mut payload, id);
        put_varint(&mut payload, val);
    }
    let mut out = frame_header(FRAME_SETTINGS, payload.len() as u64);
    out.extend_from_slice(&payload);
    out
}

pub(crate) fn check_settings(mut payload: &[u8]) -> Result<(), Fault> {
    let mut seen = Vec::new();
    while !payload.is_empty() {
        let (id, u1) = get_varint(payload).ok_or(Fault::Connection(H3_FRAME_ERROR))?;
        let rest = payload.get(u1..).ok_or(Fault::Connection(H3_FRAME_ERROR))?;
        let (val, u2) = get_varint(rest).ok_or(Fault::Connection(H3_FRAME_ERROR))?;
        payload = rest.get(u2..).ok_or(Fault::Connection(H3_FRAME_ERROR))?;
        if matches!(id, 0x02..=0x05) || seen.contains(&id) {
            return Err(Fault::Connection(H3_SETTINGS_ERROR));
        }
        seen.push(id);
        let _ = val;
    }
    Ok(())
}

fn put_prefixed(out: &mut Vec<u8>, top: u8, prefix_bits: u8, mut val: u64) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if val < max_prefix {
        out.push(top | (val as u8));
        return;
    }
    out.push(top | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push((val as u8 & 0x7f) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn get_prefixed(buf: &[u8], prefix_bits: u8) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut value = u64::from(first & mask);
    if value < u64::from(mask) {
        return Some((value, 1));
    }
    for (idx, &byte) in buf.get(1..)?.iter().enumerate() {
        if idx >= 5 {
            return None;
        }
        value += u64::from(byte & 0x7f) << (7 * idx);
        if byte & 0x80 == 0 {
            return (value <= u64::from(u32::MAX)).then_some((value, idx + 2));
        }
    }
    None
}

struct HeaderBudget {
    fields: usize,
    bytes: usize,
}

impl HeaderBudget {
    fn take(&mut self, n: usize) -> Result<(), Fault> {
        self.bytes = self
            .bytes
            .checked_sub(n)
            .ok_or(Fault::Stream(H3_EXCESSIVE_LOAD))?;
        Ok(())
    }
}

fn get_h3_string(
    buf: &[u8],
    prefix_bits: u8,
    budget: &mut HeaderBudget,
) -> Result<(String, usize), Fault> {
    let failed = Fault::Connection(QPACK_DECOMPRESSION_FAILED);
    let first = *buf.first().ok_or(failed)?;
    let huffman = first & (1 << prefix_bits) != 0;
    let (len, used) = get_prefixed(buf, prefix_bits).ok_or(failed)?;
    let end = used.checked_add(len as usize).ok_or(failed)?;
    let raw = buf.get(used..end).ok_or(failed)?;
    let bytes = if huffman {
        huffman_decode(raw, budget)?
    } else {
        budget.take(raw.len())?;
        raw.to_vec()
    };
    let text = String::from_utf8(bytes).map_err(|_| Fault::Stream(H3_MESSAGE_ERROR))?;
    Ok((text, end))
}

pub(crate) fn decode_field_section(buf: &[u8]) -> Result<Vec<(String, String)>, Fault> {
    let failed = Fault::Connection(QPACK_DECOMPRESSION_FAILED);
    let (ric, u1) = get_prefixed(buf, 8).ok_or(failed)?;
    let rest0 = buf.get(u1..).ok_or(failed)?;
    let base_byte = *rest0.first().ok_or(failed)?;
    let (delta_base, u2) = get_prefixed(rest0, 7).ok_or(failed)?;
    if ric != 0 || base_byte & 0x80 != 0 || delta_base != 0 {
        return Err(failed);
    }
    let mut rest = rest0.get(u2..).ok_or(failed)?;
    let mut budget = HeaderBudget {
        fields: MAX_FIELDS,
        bytes: MAX_FIELD_SECTION,
    };
    let mut fields = Vec::new();
    while let Some(&first) = rest.first() {
        budget.fields = budget
            .fields
            .checked_sub(1)
            .ok_or(Fault::Stream(H3_EXCESSIVE_LOAD))?;
        let pair = if first & 0x80 != 0 {
            let (idx, u) = get_prefixed(rest, 6).ok_or(failed)?;
            rest = rest.get(u..).ok_or(failed)?;
            let (n, v) = static_entry(first & 0x40 != 0, idx).ok_or(failed)?;
            budget.take(n.len() + v.len())?;
            (n.to_owned(), v.to_owned())
        } else if first & 0x40 != 0 {
            let (idx, u) = get_prefixed(rest, 4).ok_or(failed)?;
            rest = rest.get(u..).ok_or(failed)?;
            let (n, _) = static_entry(first & 0x10 != 0, idx).ok_or(failed)?;
            budget.take(n.len())?;
            let (v, uv) = get_h3_string(rest, 7, &mut budget)?;
            rest = rest.get(uv..).ok_or(failed)?;
            (n.to_owned(), v)
        } else if first & 0x20 != 0 {
            let (n, un) = get_h3_string(rest, 3, &mut budget)?;
            rest = rest.get(un..).ok_or(failed)?;
            let (v, uv) = get_h3_string(rest, 7, &mut budget)?;
            rest = rest.get(uv..).ok_or(failed)?;
            (n, v)
        } else {
            return Err(failed);
        };
        fields.push(pair);
    }
    Ok(fields)
}

fn static_entry(is_static: bool, index: u64) -> Option<(&'static str, &'static str)> {
    if !is_static {
        return None;
    }
    STATIC_TABLE.get(usize::try_from(index).ok()?).copied()
}

pub(crate) fn encode_field_section(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = vec![0, 0];
    for &(name, value) in fields {
        let found = STATIC_TABLE
            .iter()
            .position(|&(n, v)| n == name && v == value)
            .map(|idx| (idx, true))
            .or_else(|| {
                STATIC_TABLE
                    .iter()
                    .position(|&(n, _)| n == name)
                    .map(|idx| (idx, false))
            });
        match found {
            Some((idx, true)) => put_prefixed(&mut out, 0xc0, 6, idx as u64),
            Some((idx, false)) => {
                put_prefixed(&mut out, 0x50, 4, idx as u64);
                put_prefixed(&mut out, 0x00, 7, value.len() as u64);
                out.extend_from_slice(value.as_bytes());
            }
            None => {
                put_prefixed(&mut out, 0x20, 3, name.len() as u64);
                out.extend_from_slice(name.as_bytes());
                put_prefixed(&mut out, 0x00, 7, value.len() as u64);
                out.extend_from_slice(value.as_bytes());
            }
        }
    }
    out
}

pub(crate) fn headers_frame(fields: &[(&str, &str)]) -> Vec<u8> {
    let sec = encode_field_section(fields);
    let mut out = frame_header(FRAME_HEADERS, sec.len() as u64);
    out.extend_from_slice(&sec);
    out
}

pub(crate) fn parse_status(fields: &[(String, String)]) -> Option<u16> {
    let (name, val) = fields.first()?;
    (name == ":status" && val.len() == 3)
        .then(|| val.parse().ok())
        .flatten()
}

const STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

#[derive(Clone, Copy, Default)]
struct HuffNode {
    next: [u16; 2],
    symbol: Option<u8>,
}

fn huffman_tree() -> &'static [HuffNode] {
    static TREE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TREE.get_or_init(|| {
        let mut nodes = vec![HuffNode::default()];
        for (sym, &(code, bits)) in HUFFMAN_TABLE.iter().enumerate() {
            let mut at = 0usize;
            for shift in (0..bits).rev() {
                let bit = ((code >> shift) & 1) as usize;
                let next_idx = nodes
                    .get(at)
                    .and_then(|n| n.next.get(bit))
                    .copied()
                    .unwrap_or(0);
                if next_idx == 0 {
                    let new_idx = nodes.len() as u16;
                    if let Some(node) = nodes.get_mut(at)
                        && let Some(slot) = node.next.get_mut(bit)
                    {
                        *slot = new_idx;
                    }
                    nodes.push(HuffNode::default());
                    at = usize::from(new_idx);
                } else {
                    at = usize::from(next_idx);
                }
            }
            if let Some(node) = nodes.get_mut(at) {
                node.symbol = Some(sym as u8);
            }
        }
        nodes
    })
}

fn huffman_decode(input: &[u8], budget: &mut HeaderBudget) -> Result<Vec<u8>, Fault> {
    let failed = Fault::Connection(QPACK_DECOMPRESSION_FAILED);
    let tree = huffman_tree();
    let mut out = Vec::new();
    let (mut at, mut pending_bits, mut pending_ones) = (0usize, 0u8, true);
    for &byte in input {
        for shift in (0..8).rev() {
            let bit = usize::from((byte >> shift) & 1);
            at = tree
                .get(at)
                .and_then(|n| n.next.get(bit))
                .copied()
                .map_or(0, usize::from);
            if at == 0 {
                return Err(failed);
            }
            pending_bits += 1;
            pending_ones &= bit == 1;
            if let Some(sym) = tree.get(at).and_then(|n| n.symbol) {
                budget.take(1)?;
                out.push(sym);
                (at, pending_bits, pending_ones) = (0, 0, true);
            }
        }
    }
    if at != 0 && (!pending_ones || pending_bits > 7) {
        return Err(failed);
    }
    Ok(out)
}

#[rustfmt::skip]
const HUFFMAN_TABLE: [(u32, u8); 256] = [
    (0x1ff8,13),(0x7fffd8,23),(0xfffffe2,28),(0xfffffe3,28),(0xfffffe4,28),(0xfffffe5,28),(0xfffffe6,28),(0xfffffe7,28),
    (0xfffffe8,28),(0xffffea,24),(0x3ffffffc,30),(0xfffffe9,28),(0xfffffea,28),(0x3ffffffd,30),(0xfffffeb,28),(0xfffffec,28),
    (0xfffffed,28),(0xfffffee,28),(0xfffffef,28),(0xffffff0,28),(0xffffff1,28),(0xffffff2,28),(0x3ffffffe,30),(0xffffff3,28),
    (0xffffff4,28),(0xffffff5,28),(0xffffff6,28),(0xffffff7,28),(0xffffff8,28),(0xffffff9,28),(0xffffffa,28),(0xffffffb,28),
    (0x14,6),(0x3f8,10),(0x3f9,10),(0xffa,12),(0x1ff9,13),(0x15,6),(0xf8,8),(0x7fa,11),
    (0x3fa,10),(0x3fb,10),(0xf9,8),(0x7fb,11),(0xfa,8),(0x16,6),(0x17,6),(0x18,6),
    (0x0,5),(0x1,5),(0x2,5),(0x19,6),(0x1a,6),(0x1b,6),(0x1c,6),(0x1d,6),
    (0x1e,6),(0x1f,6),(0x5c,7),(0xfb,8),(0x7ffc,15),(0x20,6),(0xffb,12),(0x3fc,10),
    (0x1ffa,13),(0x21,6),(0x5d,7),(0x5e,7),(0x5f,7),(0x60,7),(0x61,7),(0x62,7),
    (0x63,7),(0x64,7),(0x65,7),(0x66,7),(0x67,7),(0x68,7),(0x69,7),(0x6a,7),
    (0x6b,7),(0x6c,7),(0x6d,7),(0x6e,7),(0x6f,7),(0x70,7),(0x71,7),(0x72,7),
    (0xfc,8),(0x73,7),(0xfd,8),(0x1ffb,13),(0x7fff0,19),(0x1ffc,13),(0x3ffc,14),(0x22,6),
    (0x7ffd,15),(0x3,5),(0x23,6),(0x4,5),(0x24,6),(0x5,5),(0x25,6),(0x26,6),
    (0x27,6),(0x6,5),(0x74,7),(0x75,7),(0x28,6),(0x29,6),(0x2a,6),(0x7,5),
    (0x2b,6),(0x76,7),(0x2c,6),(0x8,5),(0x9,5),(0x2d,6),(0x77,7),(0x78,7),
    (0x79,7),(0x7a,7),(0x7b,7),(0x7ffe,15),(0x7fc,11),(0x3ffd,14),(0x1ffd,13),(0xffffffc,28),
    (0xfffe6,20),(0x3fffd2,22),(0xfffe7,20),(0xfffe8,20),(0x3fffd3,22),(0x3fffd4,22),(0x3fffd5,22),(0x7fffd9,23),
    (0x3fffd6,22),(0x7fffda,23),(0x7fffdb,23),(0x7fffdc,23),(0x7fffdd,23),(0x7fffde,23),(0xffffeb,24),(0x7fffdf,23),
    (0xffffec,24),(0xffffed,24),(0x3fffd7,22),(0x7fffe0,23),(0xffffee,24),(0x7fffe1,23),(0x7fffe2,23),(0x7fffe3,23),
    (0x7fffe4,23),(0x1fffdc,21),(0x3fffd8,22),(0x7fffe5,23),(0x3fffd9,22),(0x7fffe6,23),(0x7fffe7,23),(0xffffef,24),
    (0x3fffda,22),(0x1fffdd,21),(0xfffe9,20),(0x3fffdb,22),(0x3fffdc,22),(0x7fffe8,23),(0x7fffe9,23),(0x1fffde,21),
    (0x7fffea,23),(0x3fffdd,22),(0x3fffde,22),(0xfffff0,24),(0x1fffdf,21),(0x3fffdf,22),(0x7fffeb,23),(0x7fffec,23),
    (0x1fffe0,21),(0x1fffe1,21),(0x3fffe0,22),(0x1fffe2,21),(0x7fffed,23),(0x3fffe1,22),(0x7fffee,23),(0x7fffef,23),
    (0xfffea,20),(0x3fffe2,22),(0x3fffe3,22),(0x3fffe4,22),(0x7ffff0,23),(0x3fffe5,22),(0x3fffe6,22),(0x7ffff1,23),
    (0x3ffffe0,26),(0x3ffffe1,26),(0xfffeb,20),(0x7fff1,19),(0x3fffe7,22),(0x7ffff2,23),(0x3fffe8,22),(0x1ffffec,25),
    (0x3ffffe2,26),(0x3ffffe3,26),(0x3ffffe4,26),(0x7ffffde,27),(0x7ffffdf,27),(0x3ffffe5,26),(0xfffff1,24),(0x1ffffed,25),
    (0x7fff2,19),(0x1fffe3,21),(0x3ffffe6,26),(0x7ffffe0,27),(0x7ffffe1,27),(0x3ffffe7,26),(0x7ffffe2,27),(0xfffff2,24),
    (0x1fffe4,21),(0x1fffe5,21),(0x3ffffe8,26),(0x3ffffe9,26),(0xffffffd,28),(0x7ffffe3,27),(0x7ffffe4,27),(0x7ffffe5,27),
    (0xfffec,20),(0xfffff3,24),(0xfffed,20),(0x1fffe6,21),(0x3fffe9,22),(0x1fffe7,21),(0x1fffe8,21),(0x7ffff3,23),
    (0x3fffea,22),(0x3fffeb,22),(0x1ffffee,25),(0x1ffffef,25),(0xfffff4,24),(0xfffff5,24),(0x3ffffea,26),(0x7ffff4,23),
    (0x3ffffeb,26),(0x7ffffe6,27),(0x3ffffec,26),(0x3ffffed,26),(0x7ffffe7,27),(0x7ffffe8,27),(0x7ffffe9,27),(0x7ffffea,27),
    (0x7ffffeb,27),(0xffffffe,28),(0x7ffffec,27),(0x7ffffed,27),(0x7ffffee,27),(0x7ffffef,27),(0x7fffff0,27),(0x3ffffee,26),
];
