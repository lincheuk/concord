use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use super::crypto::{BUD_VERSION, TAG_LEN, aes128_ecb_block};

pub(crate) const MIN_SHORT_DATAGRAM: usize = 32;
pub(crate) const MIN_LONG_DATAGRAM: usize = 48;
pub(crate) const FIXED_BIT: u8 = 0x40;
pub(crate) const LONG_HEADER_BIT: u8 = 0x80;
pub(crate) const MAX_CID_LEN: usize = 20;
pub(crate) const SERVER_CID_LEN: usize = 8;
pub(crate) const INITIAL_DCID_LEN: usize = 16;
pub(crate) const MAX_VARINT: u64 = (1 << 62) - 1;

pub(crate) fn varint(value: u64) -> ([u8; 8], usize) {
    let value = value.min(MAX_VARINT);
    let mut bytes = [0u8; 8];
    let len = if value < 1 << 6 {
        bytes[0] = value as u8;
        1
    } else if value < 1 << 14 {
        let encoded = ((value as u16) | 0x4000).to_be_bytes();
        bytes[0] = encoded[0];
        bytes[1] = encoded[1];
        2
    } else if value < 1 << 30 {
        let encoded = ((value as u32) | 0x8000_0000).to_be_bytes();
        bytes[0] = encoded[0];
        bytes[1] = encoded[1];
        bytes[2] = encoded[2];
        bytes[3] = encoded[3];
        4
    } else {
        bytes = (value | 0xc000_0000_0000_0000).to_be_bytes();
        8
    };
    (bytes, len)
}

pub(crate) fn put_varint(out: &mut Vec<u8>, value: u64) {
    let (bytes, len) = varint(value);
    if let Some(slice) = bytes.get(..len) {
        out.extend_from_slice(slice);
    }
}

pub(crate) fn get_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(..len)?;
    let mut value = u64::from(first & 0x3f);
    if let Some(rest) = bytes.get(1..) {
        for &byte in rest {
            value = (value << 8) | u64::from(byte);
        }
    }
    Some((value, len))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    Short,
    Long,
}

#[derive(Clone)]
pub(crate) struct Mask {
    key: [u8; 16],
}

impl Mask {
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        Self { key: *key }
    }

    pub(crate) fn first_block(&self, sample: &[u8; TAG_LEN]) -> [u8; TAG_LEN] {
        aes128_ecb_block(&self.key, sample)
    }

    fn apply_ctr(&self, body: &mut [u8], sample: &[u8; TAG_LEN]) {
        let mut counter = u128::from_be_bytes(*sample);
        for chunk in body.chunks_mut(TAG_LEN) {
            let ctr_bytes = counter.to_be_bytes();
            let block = aes128_ecb_block(&self.key, &ctr_bytes);
            for (dst, &k) in chunk.iter_mut().zip(block.iter()) {
                *dst ^= k;
            }
            counter = counter.wrapping_add(1);
        }
    }

    pub(crate) fn mask(&self, datagram: &mut [u8]) -> bool {
        let Some(&first) = datagram.first() else {
            return false;
        };
        let is_long = first & LONG_HEADER_BIT != 0;
        let min_len = if is_long {
            MIN_LONG_DATAGRAM
        } else {
            MIN_SHORT_DATAGRAM
        };
        if datagram.len() < min_len {
            return false;
        }
        let body_len = datagram.len() - TAG_LEN;
        let Some((body, tail)) = datagram.split_at_mut_checked(body_len) else {
            return false;
        };
        let Ok(sample): Result<&[u8; TAG_LEN], _> = (&*tail).try_into() else {
            return false;
        };
        if is_long {
            self.apply_ctr(body, sample);
        } else if let Some(head) = body.get_mut(..TAG_LEN) {
            let block = self.first_block(sample);
            for (dst, &k) in head.iter_mut().zip(block.iter()) {
                *dst ^= k;
            }
        }
        true
    }

    pub(crate) fn unmask(&self, datagram: &mut [u8]) -> Option<Shape> {
        if datagram.len() < MIN_SHORT_DATAGRAM {
            return None;
        }
        let total_len = datagram.len();
        let body_len = total_len - TAG_LEN;
        let (body, tail) = datagram.split_at_mut_checked(body_len)?;
        let sample: [u8; TAG_LEN] = (&*tail).try_into().ok()?;
        let first_block = self.first_block(&sample);
        let unmasked_first = *body.first()? ^ first_block[0];
        if unmasked_first & LONG_HEADER_BIT == 0 {
            let head = body.get_mut(..TAG_LEN)?;
            for (dst, &k) in head.iter_mut().zip(first_block.iter()) {
                *dst ^= k;
            }
            Some(Shape::Short)
        } else {
            if total_len < MIN_LONG_DATAGRAM {
                return None;
            }
            self.apply_ctr(body, &sample);
            Some(Shape::Long)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LongType {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

pub(crate) struct LongHeader<'a> {
    pub(crate) ty: LongType,
    pub(crate) version: u32,
    pub(crate) dcid: &'a [u8],
    pub(crate) scid: &'a [u8],
    pub(crate) token_len: usize,
    pub(crate) packet_len: usize,
    pub(crate) pn_offset: usize,
}

impl<'a> LongHeader<'a> {
    pub(crate) fn parse(buf: &'a [u8]) -> Option<Self> {
        let (&first, rest) = buf.split_first()?;
        if first & LONG_HEADER_BIT == 0 || first & FIXED_BIT == 0 {
            return None;
        }
        let (ver_bytes, after_ver) = rest.split_first_chunk::<4>()?;
        let version = u32::from_be_bytes(*ver_bytes);
        let (&dcid_len_u8, after_dcid_len) = after_ver.split_first()?;
        let dcid_len = usize::from(dcid_len_u8);
        if dcid_len > MAX_CID_LEN {
            return None;
        }
        let (dcid, after_dcid) = after_dcid_len.split_at_checked(dcid_len)?;
        let (&scid_len_u8, after_scid_len) = after_dcid.split_first()?;
        let scid_len = usize::from(scid_len_u8);
        if scid_len > MAX_CID_LEN {
            return None;
        }
        let (scid, after_scid) = after_scid_len.split_at_checked(scid_len)?;
        let mut cursor = buf.len() - after_scid.len();

        let type_bits = (first >> 4) & 0x03;
        let ty = if version == 0x6b33_43cf {
            match type_bits {
                0 => LongType::Retry,
                1 => LongType::Initial,
                2 => LongType::ZeroRtt,
                _ => LongType::Handshake,
            }
        } else {
            match type_bits {
                0 => LongType::Initial,
                1 => LongType::ZeroRtt,
                2 => LongType::Handshake,
                _ => LongType::Retry,
            }
        };

        if ty == LongType::Retry {
            return Some(Self {
                ty,
                version,
                dcid,
                scid,
                token_len: 0,
                packet_len: 0,
                pn_offset: cursor,
            });
        }

        let token_len = if ty == LongType::Initial {
            let (tlen, used) = get_varint(after_scid)?;
            let tlen_usize = usize::try_from(tlen).ok()?;
            cursor = cursor.checked_add(used)?.checked_add(tlen_usize)?;
            buf.get(..cursor)?;
            tlen_usize
        } else {
            0
        };

        let after_token = buf.get(cursor..)?;
        let (len, used) = get_varint(after_token)?;
        let len_usize = usize::try_from(len).ok()?;
        let pn_offset = cursor.checked_add(used)?;
        let packet_len = pn_offset.checked_add(len_usize)?;
        if packet_len > buf.len() {
            return None;
        }

        Some(Self {
            ty,
            version,
            dcid,
            scid,
            token_len,
            packet_len,
            pn_offset,
        })
    }
}

#[derive(Default)]
pub(crate) struct ClientOutcome {
    pub(crate) settings: OnceLock<Vec<u8>>,
    pub(crate) zero_rtt: OnceLock<bool>,
    pub(crate) peer_finished: AtomicBool,
}

pub(crate) struct ClientAdmission {
    server_addr: SocketAddr,
    outcome: Arc<ClientOutcome>,
    closed: Arc<AtomicBool>,
}

impl ClientAdmission {
    pub(crate) fn new(
        server_addr: SocketAddr,
        outcome: Arc<ClientOutcome>,
        closed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            server_addr,
            outcome,
            closed,
        }
    }

    pub(crate) fn passes(&self, shape: Shape, datagram: &[u8], remote: SocketAddr) -> bool {
        if remote.port() != self.server_addr.port()
            || remote.ip().to_canonical() != self.server_addr.ip().to_canonical()
        {
            return false;
        }
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        match shape {
            Shape::Short => datagram.first().is_some_and(|first| first & FIXED_BIT != 0),
            Shape::Long => {
                let mut rest = datagram;
                let mut handshake_seen = false;
                while let Some(&first) = rest.first() {
                    if first & LONG_HEADER_BIT == 0 {
                        return first & FIXED_BIT != 0;
                    }
                    let Some(header) = LongHeader::parse(rest) else {
                        return false;
                    };
                    if header.packet_len == 0 {
                        return false;
                    }
                    let known = header.version == BUD_VERSION
                        && header.dcid.is_empty()
                        && header.scid.len() == SERVER_CID_LEN
                        && match header.ty {
                            LongType::Initial => {
                                header.token_len == 0
                                    && !handshake_seen
                                    && !self.outcome.peer_finished.load(Ordering::Acquire)
                            }
                            LongType::Handshake => {
                                handshake_seen = true;
                                true
                            }
                            LongType::ZeroRtt | LongType::Retry => false,
                        };
                    if !known {
                        return false;
                    }
                    let Some(next) = rest.get(header.packet_len..) else {
                        return false;
                    };
                    rest = next;
                }
                true
            }
        }
    }
}
