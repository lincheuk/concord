use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use concord_common::Tasks;
use concord_config::proxy::BudOpts;
use concord_tls::{TlsOptions, TrustStore, parse_certificates, quic_client_config};
use quinn::{Connection, RecvStream, SendStream, VarInt};
use tokio::sync::Mutex;

use super::crypto::{
    BudError, ClientHandshake, HASH_LEN, MAX_SERVER_SETTINGS, ServerPublicKey, UserKey,
    random_array,
};
use super::h3_codec::{
    FRAME_DATA, FRAME_HEADERS, FRAME_PUSH_PROMISE, FRAME_SETTINGS, Fault, H3_EXCESSIVE_LOAD,
    H3_FRAME_ERROR, MAX_FIELD_SECTION, check_settings, decode_field_section, frame_header,
    headers_frame, parse_status, settings_frame,
};
use super::mask::get_varint;
use crate::ctx::{BuildCtx, BuildError};

pub(crate) const AUTH_EKM_LABEL: &[u8] = b"EXPORTER-bud-h3-auth-v1";
pub(crate) const H3_ALPN: &str = "h3";
pub(crate) const MAX_AUTH_PATH: usize = 1024;
pub(crate) const MIN_AUTH_PATH: usize = 2;

const STREAM_CONTROL: u64 = 0x00;
const STREAM_PUSH: u64 = 0x01;
const STREAM_QPACK_ENCODER: u64 = 0x02;
const STREAM_QPACK_DECODER: u64 = 0x03;

const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;

const H3_STREAM_CREATION_ERROR: u32 = 0x0103;
const H3_CLOSED_CRITICAL_STREAM: u32 = 0x0104;
const H3_FRAME_UNEXPECTED: u32 = 0x0105;
const H3_MISSING_SETTINGS: u32 = 0x010a;

const MAX_RESPONSE_BODY: usize = 4 << 10;
const MAX_UNI_STREAMS_TOTAL: u32 = 32;
const MAX_QPACK_STREAM_BYTES: usize = 4 << 10;
const MAX_CONTROL_STREAM_BYTES: usize = 16 << 10;
const READ_STEP: usize = 512;

enum ReadFailure {
    Gone,
    Fault(Fault),
}

impl From<Fault> for ReadFailure {
    fn from(f: Fault) -> Self {
        Self::Fault(f)
    }
}

pub(crate) fn validate_auth_path(path: &str) -> Result<(), BuildError> {
    let bytes = path.as_bytes();
    if !(MIN_AUTH_PATH..=MAX_AUTH_PATH).contains(&bytes.len()) || !path.starts_with('/') {
        return Err(BuildError::invalid(
            "bud h3 auth-path must start with '/' and be 2..=1024 bytes",
        ));
    }
    if bytes
        .iter()
        .any(|&b| !(0x21..=0x7e).contains(&b) || matches!(b, b'?' | b'#' | b'\\'))
    {
        return Err(BuildError::invalid(
            "bud h3 auth-path contains invalid characters",
        ));
    }
    Ok(())
}

pub(crate) fn build_h3_tls_config(
    opts: &BudOpts,
    ctx: &BuildCtx,
) -> Result<Arc<rustls::ClientConfig>, BuildError> {
    let has_ca = !opts.ca.trim().is_empty() || !opts.ca_str.trim().is_empty();
    let has_pin = !opts.fingerprint.trim().is_empty();
    let count = usize::from(has_ca) + usize::from(has_pin) + usize::from(opts.skip_cert_verify);
    if count > 1 {
        return Err(BuildError::invalid(
            "bud h3: ca/ca-str, fingerprint, and skip-cert-verify are mutually exclusive",
        ));
    }

    let trust = if !opts.ca_str.trim().is_empty() {
        let certs = parse_certificates(&opts.ca_str);
        if certs.is_empty() {
            return Err(BuildError::invalid(
                "bud h3 ca-str contains no certificates",
            ));
        }
        TrustStore::from_parts(Vec::new(), &[], certs)
    } else if !opts.ca.trim().is_empty() {
        let bytes = ctx.read_file("ca", opts.ca.trim())?;
        let pem = std::str::from_utf8(&bytes)
            .map_err(|_| BuildError::invalid("bud h3 ca file is not valid UTF-8 PEM"))?;
        let certs = parse_certificates(pem);
        if certs.is_empty() {
            return Err(BuildError::invalid(
                "bud h3 ca file contains no certificates",
            ));
        }
        TrustStore::from_parts(Vec::new(), &[], certs)
    } else {
        ctx.trust.clone()
    };

    let sni = if opts.sni.trim().is_empty() {
        opts.server.trim().to_owned()
    } else {
        opts.sni.trim().to_owned()
    };

    let options = TlsOptions {
        server_name: Some(sni),
        alpn: vec![H3_ALPN.to_owned()],
        fingerprint: (!opts.fingerprint.trim().is_empty())
            .then(|| opts.fingerprint.trim().to_owned()),
        skip_cert_verify: opts.skip_cert_verify,
        ..TlsOptions::default()
    };
    Ok(quic_client_config(&options, trust, &[H3_ALPN])?)
}

pub(crate) struct CriticalStreams {
    _control: SendStream,
    _qpack: [SendStream; 2],
}

pub(crate) type Control = Arc<Mutex<Option<CriticalStreams>>>;

pub(crate) fn start_streams(connection: &Connection, tasks: &Tasks) -> Control {
    let control = Control::default();
    let c1 = connection.clone();
    let ctrl = control.clone();
    tasks.spawn(async move {
        let held = tokio::select! {
            own = open_critical_streams(&c1) => own,
            _ = c1.closed() => return,
        };
        *ctrl.lock().await = held;
        c1.closed().await;
        ctrl.lock().await.take();
    });
    let c2 = connection.clone();
    let tasks_clone = tasks.clone();
    tasks.spawn(async move {
        read_peer_streams(c2, tasks_clone).await;
    });
    control
}

async fn open_critical_streams(connection: &Connection) -> Option<CriticalStreams> {
    let mut control = connection.open_uni().await.ok()?;
    let settings = settings_frame(&[
        (SETTING_QPACK_MAX_TABLE_CAPACITY, 0),
        (SETTING_MAX_FIELD_SECTION_SIZE, MAX_FIELD_SECTION as u64),
        (SETTING_QPACK_BLOCKED_STREAMS, 0),
    ]);
    let mut init = vec![STREAM_CONTROL as u8];
    init.extend_from_slice(&settings);
    control.write_all(&init).await.ok()?;

    let mut encoder = connection.open_uni().await.ok()?;
    encoder
        .write_all(&[STREAM_QPACK_ENCODER as u8])
        .await
        .ok()?;
    let mut decoder = connection.open_uni().await.ok()?;
    decoder
        .write_all(&[STREAM_QPACK_DECODER as u8])
        .await
        .ok()?;
    Some(CriticalStreams {
        _control: control,
        _qpack: [encoder, decoder],
    })
}

async fn read_peer_streams(connection: Connection, tasks: Tasks) {
    #[derive(Default)]
    struct Peer {
        control: AtomicBool,
        encoder: AtomicBool,
        decoder: AtomicBool,
    }
    let peer = Arc::new(Peer::default());
    let mut taken = 0u32;
    while let Ok(mut recv) = connection.accept_uni().await {
        taken += 1;
        if taken > MAX_UNI_STREAMS_TOTAL {
            connection.close(VarInt::from_u32(H3_EXCESSIVE_LOAD), b"");
            break;
        }
        let conn = connection.clone();
        let p = peer.clone();
        tasks.spawn(async move {
            let mut reader = FrameReader::new(&mut recv);
            let res: Result<(), ReadFailure> = async {
                let Some(stream_type) = reader.varint().await? else {
                    return Ok(());
                };
                let once = |seen: &AtomicBool| {
                    if seen.swap(true, Ordering::AcqRel) {
                        Err(Fault::Connection(H3_STREAM_CREATION_ERROR))
                    } else {
                        Ok(())
                    }
                };
                match stream_type {
                    STREAM_CONTROL => {
                        once(&p.control)?;
                        read_control_stream(&mut reader).await
                    }
                    STREAM_QPACK_ENCODER | STREAM_QPACK_DECODER => {
                        once(if stream_type == STREAM_QPACK_ENCODER {
                            &p.encoder
                        } else {
                            &p.decoder
                        })?;
                        match reader.drain(MAX_QPACK_STREAM_BYTES).await {
                            Ok(None) => Err(Fault::Connection(H3_EXCESSIVE_LOAD).into()),
                            Ok(Some(())) | Err(ReadFailure::Gone) => {
                                Err(Fault::Connection(H3_CLOSED_CRITICAL_STREAM).into())
                            }
                            Err(f) => Err(f),
                        }
                    }
                    STREAM_PUSH => Err(Fault::Connection(H3_STREAM_CREATION_ERROR).into()),
                    _ => Err(Fault::Stream(H3_STREAM_CREATION_ERROR).into()),
                }
            }
            .await;
            match res {
                Ok(()) | Err(ReadFailure::Gone) => {}
                Err(ReadFailure::Fault(Fault::Connection(code))) => {
                    conn.close(VarInt::from_u32(code), b"");
                }
                Err(ReadFailure::Fault(Fault::Stream(code))) => {
                    let _ = recv.stop(VarInt::from_u32(code));
                }
            }
        });
    }
}

async fn read_control_stream(reader: &mut FrameReader<'_>) -> Result<(), ReadFailure> {
    let closed = || ReadFailure::Fault(Fault::Connection(H3_CLOSED_CRITICAL_STREAM));
    let gone_is_closed = |f| match f {
        ReadFailure::Gone => closed(),
        other => other,
    };
    let mut budget = MAX_CONTROL_STREAM_BYTES as u64;
    let mut first = true;
    loop {
        let frame_type = reader
            .varint()
            .await
            .map_err(gone_is_closed)?
            .ok_or_else(closed)?;
        let len = reader
            .varint()
            .await
            .map_err(gone_is_closed)?
            .ok_or(Fault::Connection(H3_FRAME_ERROR))?;
        budget = budget
            .checked_sub(len.saturating_add(2))
            .ok_or(Fault::Connection(H3_EXCESSIVE_LOAD))?;
        match (first, frame_type) {
            (true, FRAME_SETTINGS) => {
                let payload = reader.bytes(len as usize).await.map_err(gone_is_closed)?;
                check_settings(&payload)?;
            }
            (true, _) => return Err(Fault::Connection(H3_MISSING_SETTINGS).into()),
            (false, FRAME_SETTINGS | FRAME_DATA | FRAME_HEADERS | FRAME_PUSH_PROMISE)
            | (false, 0x02 | 0x06 | 0x08 | 0x09) => {
                return Err(Fault::Connection(H3_FRAME_UNEXPECTED).into());
            }
            (false, _) => reader.skip(len).await.map_err(gone_is_closed)?,
        }
        first = false;
    }
}

pub(crate) async fn authenticate(
    connection: &Connection,
    server_public: &ServerPublicKey,
    user_key: &UserKey,
    authority: &str,
    auth_path: &str,
    hello: &[u8],
) -> Result<Vec<u8>, BudError> {
    let mut ekm = [0u8; HASH_LEN];
    connection
        .export_keying_material(&mut ekm, AUTH_EKM_LABEL, &[])
        .map_err(|_| BudError::Http3("TLS exporter unavailable"))?;
    let eph = random_array()?;
    let (handshake, message1) = ClientHandshake::start_h3(
        server_public,
        user_key,
        &ekm,
        auth_path.as_bytes(),
        hello,
        eph,
    )?;

    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|_| BudError::Http3("cannot open auth stream"))?;
    let len_str = message1.len().to_string();
    let req_headers = headers_frame(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", authority),
        (":path", auth_path),
        ("content-type", "application/octet-stream"),
        ("content-length", &len_str),
    ]);
    let mut req = Vec::with_capacity(req_headers.len() + 10 + message1.len());
    req.extend_from_slice(&req_headers);
    req.extend_from_slice(&frame_header(FRAME_DATA, message1.len() as u64));
    req.extend_from_slice(&message1);
    send.write_all(&req)
        .await
        .map_err(|_| BudError::Http3("sending auth request failed"))?;
    send.finish()
        .map_err(|_| BudError::Http3("finishing auth stream failed"))?;

    let mut reader = FrameReader::new(&mut recv);
    let mut status: Option<u16> = None;
    let mut body = Vec::new();
    while let Some(frame_type) = reader
        .varint()
        .await
        .map_err(|_| BudError::Http3("reading response failed"))?
    {
        let len = reader
            .varint()
            .await
            .map_err(|_| BudError::Http3("reading frame length failed"))?
            .ok_or(BudError::Http3("truncated response frame"))?;
        match frame_type {
            FRAME_HEADERS => {
                if len > MAX_FIELD_SECTION as u64 {
                    return Err(BudError::Http3("response headers too large"));
                }
                let raw = reader
                    .bytes(len as usize)
                    .await
                    .map_err(|_| BudError::Http3("reading response headers failed"))?;
                let fields = decode_field_section(&raw)
                    .map_err(|_| BudError::Http3("malformed QPACK response"))?;
                if status.is_none() {
                    let code = parse_status(&fields).ok_or(BudError::Http3("missing :status"))?;
                    if code != 200 {
                        return Err(BudError::Refused(code));
                    }
                    status = Some(code);
                }
            }
            FRAME_DATA => {
                if status.is_none() {
                    return Err(BudError::Http3("DATA before HEADERS"));
                }
                if len > (MAX_RESPONSE_BODY - body.len()) as u64 {
                    return Err(BudError::Http3("auth response body too large"));
                }
                let chunk = reader
                    .bytes(len as usize)
                    .await
                    .map_err(|_| BudError::Http3("reading response body failed"))?;
                body.extend_from_slice(&chunk);
            }
            0x02 | 0x06 | 0x08 | 0x09 | FRAME_SETTINGS | FRAME_PUSH_PROMISE => {
                return Err(BudError::Http3("unexpected frame on response stream"));
            }
            _ => {
                reader
                    .skip(len)
                    .await
                    .map_err(|_| BudError::Http3("skipping unknown frame failed"))?;
            }
        }
    }
    if status.is_none() {
        return Err(BudError::Http3("auth response ended before HEADERS"));
    }
    let (settings, _) = handshake.finish(&body)?;
    if settings.len() > MAX_SERVER_SETTINGS {
        return Err(BudError::Http3("server settings too long"));
    }
    Ok(settings)
}

struct FrameReader<'a> {
    recv: &'a mut RecvStream,
    buf: Vec<u8>,
}

impl<'a> FrameReader<'a> {
    fn new(recv: &'a mut RecvStream) -> Self {
        Self {
            recv,
            buf: Vec::new(),
        }
    }

    async fn read_more(&mut self) -> Result<bool, ReadFailure> {
        let mut chunk = [0u8; READ_STEP];
        match self.recv.read(&mut chunk).await {
            Ok(Some(n)) => {
                if let Some(s) = chunk.get(..n) {
                    self.buf.extend_from_slice(s);
                }
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(_) => Err(ReadFailure::Gone),
        }
    }

    async fn varint(&mut self) -> Result<Option<u64>, ReadFailure> {
        loop {
            if let Some((val, used)) = get_varint(&self.buf) {
                self.buf.drain(..used);
                return Ok(Some(val));
            }
            if !self.read_more().await? {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(Fault::Connection(H3_FRAME_ERROR).into())
                };
            }
        }
    }

    async fn bytes(&mut self, len: usize) -> Result<Vec<u8>, ReadFailure> {
        while self.buf.len() < len {
            if !self.read_more().await? {
                return Err(Fault::Connection(H3_FRAME_ERROR).into());
            }
        }
        Ok(self.buf.drain(..len).collect())
    }

    async fn skip(&mut self, mut len: u64) -> Result<(), ReadFailure> {
        let take = len.min(self.buf.len() as u64) as usize;
        self.buf.drain(..take);
        len -= take as u64;
        while len > 0 {
            if !self.read_more().await? {
                return Err(Fault::Connection(H3_FRAME_ERROR).into());
            }
            let drop_n = len.min(self.buf.len() as u64) as usize;
            self.buf.drain(..drop_n);
            len -= drop_n as u64;
        }
        Ok(())
    }

    async fn drain(&mut self, limit: usize) -> Result<Option<()>, ReadFailure> {
        let mut total = self.buf.len();
        self.buf.clear();
        while total <= limit {
            let mut chunk = [0u8; READ_STEP];
            match self.recv.read(&mut chunk).await {
                Ok(Some(n)) => total = total.saturating_add(n),
                Ok(None) => return Ok(Some(())),
                Err(_) => return Err(ReadFailure::Gone),
            }
        }
        Ok(None)
    }
}
