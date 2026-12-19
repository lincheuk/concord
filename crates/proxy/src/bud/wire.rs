use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::Bytes;
use concord_common::Address;

use super::crypto::{BudError, MAX_CLIENT_HELLO, random_array};
use super::mask::{get_varint, put_varint, varint};

pub(crate) const RECORD_HELLO: u64 = 0x01;
pub(crate) const RECORD_SETTINGS: u64 = 0x02;
pub(crate) const FEATURE_UDP: u64 = 0x01;
pub(crate) const DEFAULT_FLOW_TABLE_SIZE: u32 = 1024;
pub(crate) const MAX_FLOW_TABLE_SIZE: u32 = 65_536;
pub(crate) const MAX_PADDING: u16 = 4096;

const HELLO_DOWN_RATE: u64 = 0x01;
const HELLO_FEATURES: u64 = 0x02;
const HELLO_FLOW_TABLE: u64 = 0x03;

const SETTINGS_UDP: u64 = 0x01;
const SETTINGS_RECV_RATE: u64 = 0x02;
const SETTINGS_FLOW_TABLE: u64 = 0x03;
const SETTINGS_QUIC: u64 = 0x04;

pub(crate) const CMD_CONNECT: u8 = 0x01;
pub(crate) const MAX_TCP_REQUEST_PADDING: usize = 4096;
pub(crate) const MAX_RESPONSE_HEAD: usize = 1 + 8 + MAX_TCP_REQUEST_PADDING;
const ADDR_IPV4: u8 = 0x01;
const ADDR_DOMAIN: u8 = 0x03;
const ADDR_IPV6: u8 = 0x04;

pub(crate) const FORM_CONTROL: u64 = 3;
pub(crate) const OP_PROBE: u8 = 3;

pub(crate) const QUIC_BLOCK_PORT: u16 = 443;
pub(crate) const MIN_INITIAL_DATAGRAM: usize = 1200;
const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;
const QUIC_MIN_INITIAL_LENGTH: u64 = 18;
pub(crate) const AUTO_MIN_SAMPLES: u64 = 50;
pub(crate) const AUTO_ENTER_LOSS: f64 = 0.02;
const AUTO_EXIT_LOSS: f64 = 0.005;
pub(crate) const AUTO_MIN_HOLD: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum QuicPolicy {
    #[default]
    Auto,
    Block,
    Tunnel,
}

impl QuicPolicy {
    pub(crate) fn from_opt(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" => None,
            "auto" => Some(Self::Auto),
            "block" => Some(Self::Block),
            "tunnel" => Some(Self::Tunnel),
            _ => None,
        }
    }

    pub(crate) fn from_wire(byte: u8) -> Self {
        match byte {
            1 => Self::Block,
            2 => Self::Tunnel,
            _ => Self::Auto,
        }
    }
}

pub(crate) fn probe_datagram() -> Bytes {
    Bytes::from_static(&[FORM_CONTROL as u8, OP_PROBE])
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Hello {
    pub(crate) down_rate: u64,
    pub(crate) features: u64,
    pub(crate) flow_table_size: u32,
}

impl Hello {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, BudError> {
        let mut fields = Vec::with_capacity(24);
        let mut put_varint_field = |tag: u64, val: u64| {
            let (enc, len) = varint(val);
            put_varint(&mut fields, tag);
            put_varint(&mut fields, len as u64);
            if let Some(s) = enc.get(..len) {
                fields.extend_from_slice(s);
            }
        };
        if self.down_rate > 0 {
            put_varint_field(HELLO_DOWN_RATE, self.down_rate);
        }
        put_varint_field(HELLO_FEATURES, self.features);
        put_varint_field(HELLO_FLOW_TABLE, u64::from(self.flow_table_size));
        let mut out = Vec::with_capacity(4 + fields.len());
        put_varint(&mut out, RECORD_HELLO);
        put_varint(&mut out, fields.len() as u64);
        out.extend_from_slice(&fields);
        if out.len() > MAX_CLIENT_HELLO {
            return Err(BudError::Handshake("hello exceeds maximum length"));
        }
        Ok(out)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) udp: bool,
    pub(crate) recv_rate: u64,
    pub(crate) flow_table_size: u32,
    pub(crate) quic: QuicPolicy,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            udp: true,
            recv_rate: 0,
            flow_table_size: DEFAULT_FLOW_TABLE_SIZE,
            quic: QuicPolicy::Auto,
        }
    }
}

impl Settings {
    #[cfg(test)]
    pub(crate) fn encode(&self) -> Result<Vec<u8>, BudError> {
        let mut fields = Vec::with_capacity(24);
        put_varint(&mut fields, SETTINGS_UDP);
        put_varint(&mut fields, 1);
        fields.push(u8::from(self.udp));
        if self.recv_rate > 0 {
            let (enc, len) = varint(self.recv_rate);
            put_varint(&mut fields, SETTINGS_RECV_RATE);
            put_varint(&mut fields, len as u64);
            if let Some(s) = enc.get(..len) {
                fields.extend_from_slice(s);
            }
        }
        let (enc, len) = varint(u64::from(self.flow_table_size));
        put_varint(&mut fields, SETTINGS_FLOW_TABLE);
        put_varint(&mut fields, len as u64);
        if let Some(s) = enc.get(..len) {
            fields.extend_from_slice(s);
        }
        put_varint(&mut fields, SETTINGS_QUIC);
        put_varint(&mut fields, 1);
        fields.push(match self.quic {
            QuicPolicy::Auto => 0,
            QuicPolicy::Block => 1,
            QuicPolicy::Tunnel => 2,
        });
        let mut out = Vec::with_capacity(4 + fields.len());
        put_varint(&mut out, RECORD_SETTINGS);
        put_varint(&mut out, fields.len() as u64);
        out.extend_from_slice(&fields);
        if out.len() > super::crypto::MAX_SERVER_SETTINGS {
            return Err(BudError::Handshake("settings exceed limit"));
        }
        Ok(out)
    }

    pub(crate) fn decode(mut buf: &[u8]) -> Self {
        let mut out = Self::default();
        while !buf.is_empty() {
            let Some((kind, used)) = get_varint(buf) else {
                return Self::default();
            };
            let Some(after_kind) = buf.get(used..) else {
                return Self::default();
            };
            let Some((len, used)) = get_varint(after_kind) else {
                return Self::default();
            };
            let Ok(len_usize) = usize::try_from(len) else {
                return Self::default();
            };
            let Some(after_len) = after_kind.get(used..) else {
                return Self::default();
            };
            let Some((val, rest)) = after_len.split_at_checked(len_usize) else {
                return Self::default();
            };
            buf = rest;
            if kind == RECORD_SETTINGS {
                let mut inner = val;
                while !inner.is_empty() {
                    let Some((fkind, u1)) = get_varint(inner) else {
                        return Self::default();
                    };
                    let Some(a1) = inner.get(u1..) else {
                        return Self::default();
                    };
                    let Some((flen, u2)) = get_varint(a1) else {
                        return Self::default();
                    };
                    let Ok(flen_u) = usize::try_from(flen) else {
                        return Self::default();
                    };
                    let Some(a2) = a1.get(u2..) else {
                        return Self::default();
                    };
                    let Some((fval, irest)) = a2.split_at_checked(flen_u) else {
                        return Self::default();
                    };
                    inner = irest;
                    match fkind {
                        SETTINGS_UDP => {
                            if let Some(&b) = fval.first() {
                                out.udp = b != 0;
                            }
                        }
                        SETTINGS_RECV_RATE => {
                            if let Some((rate, _)) = get_varint(fval) {
                                out.recv_rate = rate;
                            }
                        }
                        SETTINGS_FLOW_TABLE => {
                            if let Some((size, _)) = get_varint(fval) {
                                out.flow_table_size =
                                    u32::try_from(size.min(u64::from(MAX_FLOW_TABLE_SIZE)))
                                        .unwrap_or(MAX_FLOW_TABLE_SIZE);
                            }
                        }
                        SETTINGS_QUIC => {
                            if let Some(&b) = fval.first() {
                                out.quic = QuicPolicy::from_wire(b);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        out
    }
}

pub(crate) fn encode_socks5_address(addr: &Address, out: &mut Vec<u8>) -> Result<(), BudError> {
    match addr {
        Address::Socket(sa) => match sa.ip() {
            IpAddr::V4(v4) => {
                out.push(ADDR_IPV4);
                out.extend_from_slice(&v4.octets());
                out.extend_from_slice(&sa.port().to_be_bytes());
            }
            IpAddr::V6(v6) => {
                out.push(ADDR_IPV6);
                out.extend_from_slice(&v6.octets());
                out.extend_from_slice(&sa.port().to_be_bytes());
            }
        },
        Address::Domain(host, port) => {
            let bytes = host.as_bytes();
            let Ok(len) = u8::try_from(bytes.len()) else {
                return Err(BudError::InvalidAddress);
            };
            if len == 0 {
                return Err(BudError::InvalidAddress);
            }
            out.push(ADDR_DOMAIN);
            out.push(len);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

pub(crate) fn decode_socks5_address(buf: &[u8]) -> Option<(Address, &[u8])> {
    let (&kind, rest) = buf.split_first()?;
    match kind {
        ADDR_IPV4 => {
            let (ip_bytes, after_ip) = rest.split_first_chunk::<4>()?;
            let (port_bytes, tail) = after_ip.split_first_chunk::<2>()?;
            Some((
                Address::Socket(SocketAddr::new(
                    IpAddr::from(*ip_bytes),
                    u16::from_be_bytes(*port_bytes),
                )),
                tail,
            ))
        }
        ADDR_IPV6 => {
            let (ip_bytes, after_ip) = rest.split_first_chunk::<16>()?;
            let (port_bytes, tail) = after_ip.split_first_chunk::<2>()?;
            Some((
                Address::Socket(SocketAddr::new(
                    IpAddr::from(*ip_bytes),
                    u16::from_be_bytes(*port_bytes),
                )),
                tail,
            ))
        }
        ADDR_DOMAIN => {
            let (&len_u8, after_len) = rest.split_first()?;
            if len_u8 == 0 {
                return None;
            }
            let (host_bytes, after_host) = after_len.split_at_checked(usize::from(len_u8))?;
            let (port_bytes, tail) = after_host.split_first_chunk::<2>()?;
            let host = std::str::from_utf8(host_bytes).ok()?;
            Some((Address::new(host, u16::from_be_bytes(*port_bytes)), tail))
        }
        _ => None,
    }
}

pub(crate) fn encode_tcp_request(dst: &Address, max_padding: u16) -> Result<Vec<u8>, BudError> {
    let mut out = Vec::with_capacity(64);
    out.push(CMD_CONNECT);
    encode_socks5_address(dst, &mut out)?;
    let cap = max_padding.min(MAX_PADDING);
    let pad = if cap == 0 {
        0usize
    } else {
        let r: [u8; 2] = random_array()?;
        usize::from(u16::from_be_bytes(r) % (cap + 1))
    };
    put_varint(&mut out, pad as u64);
    out.resize(out.len() + pad, 0);
    Ok(out)
}

pub(crate) fn decode_tcp_response(buf: &[u8]) -> Result<Option<(u8, usize)>, BudError> {
    let Some(&status) = buf.first() else {
        return Ok(None);
    };
    let Some(after_status) = buf.get(1..) else {
        return Ok(None);
    };
    let Some((pad_len, used)) = get_varint(after_status) else {
        if buf.len() > 16 {
            return Err(BudError::Handshake("malformed response length"));
        }
        return Ok(None);
    };
    if pad_len > MAX_TCP_REQUEST_PADDING as u64 {
        return Err(BudError::Handshake("excessive response padding"));
    }
    let total = 1 + used + (pad_len as usize);
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some((status, total)))
}

pub(crate) fn map_connect_status(status: u8) -> io::Result<()> {
    match status {
        0x00 => Ok(()),
        0x02 => Err(BudError::TargetRefused("destination refused connection".into()).into()),
        0x03 => Err(io::Error::new(
            io::ErrorKind::HostUnreachable,
            "destination unreachable",
        )),
        0x04 => Err(io::Error::from(io::ErrorKind::TimedOut)),
        0x05 => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "rejected by server policy",
        )),
        0x06 => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "malformed connect request",
        )),
        other => Err(io::Error::other(format!("bud connect failed ({other:#x})"))),
    }
}

pub(crate) fn is_long_header(packet: &[u8]) -> bool {
    packet.first().is_some_and(|b| b & 0x80 != 0)
}

pub(crate) fn classify_quic_initial(packet: &[u8]) -> Option<u32> {
    if packet.len() < MIN_INITIAL_DATAGRAM {
        return None;
    }
    let (&first, rest) = packet.split_first()?;
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let (ver_bytes, after_ver) = rest.split_first_chunk::<4>()?;
    let version = u32::from_be_bytes(*ver_bytes);
    if version != QUIC_V1 && version != QUIC_V2 {
        return None;
    }
    let packet_type = (first >> 4) & 0x03;
    let expected = if version == QUIC_V1 { 0 } else { 1 };
    if packet_type != expected {
        return None;
    }
    let (&dcid_len, after_dcid_len) = after_ver.split_first()?;
    if dcid_len > 20 {
        return None;
    }
    let (_, after_dcid) = after_dcid_len.split_at_checked(usize::from(dcid_len))?;
    let (&scid_len, after_scid_len) = after_dcid.split_first()?;
    if scid_len > 20 {
        return None;
    }
    let (_, after_scid) = after_scid_len.split_at_checked(usize::from(scid_len))?;
    let (tlen, used) = get_varint(after_scid)?;
    let (_, after_token) = after_scid
        .get(used..)?
        .split_at_checked(usize::try_from(tlen).ok()?)?;
    let (plen, used2) = get_varint(after_token)?;
    let rem = after_token.get(used2..)?.len();
    if plen < QUIC_MIN_INITIAL_LENGTH || plen > rem as u64 {
        return None;
    }
    Some(version)
}

pub(crate) struct LossGate {
    sent: u64,
    lost: u64,
    blocking_since: Option<Instant>,
}

impl LossGate {
    pub(crate) fn new() -> Self {
        Self {
            sent: 0,
            lost: 0,
            blocking_since: None,
        }
    }

    pub(crate) fn blocking(&self) -> bool {
        self.blocking_since.is_some()
    }

    pub(crate) fn update(&mut self, sent: u64, lost: u64, now: Instant) -> bool {
        self.sent = self.sent.saturating_add(sent);
        self.lost = self.lost.saturating_add(lost);
        if self.sent < AUTO_MIN_SAMPLES {
            return self.blocking();
        }
        let rate = self.lost as f64 / self.sent as f64;
        self.sent = 0;
        self.lost = 0;
        match self.blocking_since {
            None if rate >= AUTO_ENTER_LOSS => self.blocking_since = Some(now),
            Some(since)
                if rate <= AUTO_EXIT_LOSS
                    && now.saturating_duration_since(since) >= AUTO_MIN_HOLD =>
            {
                self.blocking_since = None;
            }
            _ => {}
        }
        self.blocking()
    }
}
