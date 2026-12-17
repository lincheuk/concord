use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(test)]
use chacha20poly1305::aead::AeadInOut;
#[cfg(test)]
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _};
use quinn::crypto::{
    self as qcrypto, CryptoError, ExportKeyingMaterialError, HeaderKey, HmacKey, KeyPair, Keys,
    PacketKey, Session,
};
#[cfg(test)]
use quinn::crypto::{AeadKey, HandshakeTokenKey};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    ConnectError, ConnectionId, ConnectionIdGenerator, InvalidCid, Side, TransportError,
    TransportErrorCode,
};
use zeroize::Zeroize;
#[cfg(test)]
use zeroize::ZeroizeOnDrop;

use super::crypto::{
    BUD_VERSION, ClientHandshake, Deployment, FINISH_LEN, HASH_LEN, MAX_SERVER_SETTINGS,
    ServerPublicKey, TrafficSecrets, UserKey, ct_eq, hmac, message1_len, message2_len,
    random_array,
};
#[cfg(test)]
use super::crypto::{TAG_LEN, kdf1};
use super::hop::HopShared;
use super::mask::{ClientOutcome, put_varint};
use super::packet::{
    BudCipher, BudHeaderKey, BudPacketKey, HopHook, Level, Padding, early_keys, initial_keys, keys,
    next_secret, packet_keys,
};

pub(crate) const ZERO_RTT_MAX_DATA: u32 = 1 << 20;
pub(crate) const ZERO_RTT_MAX_STREAM_DATA: u32 = 2 << 20;
pub(crate) const ZERO_RTT_MAX_BIDI_STREAMS: u32 = 64;
pub(crate) const ZERO_RTT_MAX_DATAGRAM_FRAME: u32 = 1200;

const SERVER_FLAG_EARLY_DATA: u8 = 0x01;
#[cfg(test)]
const LABEL_BUD_TOKEN: &[u8] = b"bud token";

pub(crate) fn unix_seconds(time: SystemTime) -> Option<u32> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs() as u32)
}

pub(crate) fn zero_rtt_parameters() -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    let mut put = |id: u64, value: u64| {
        let mut encoded = Vec::with_capacity(8);
        put_varint(&mut encoded, value);
        put_varint(&mut out, id);
        put_varint(&mut out, encoded.len() as u64);
        out.extend_from_slice(&encoded);
    };
    put(0x04, u64::from(ZERO_RTT_MAX_DATA));
    put(0x05, u64::from(ZERO_RTT_MAX_STREAM_DATA));
    put(0x06, u64::from(ZERO_RTT_MAX_STREAM_DATA));
    put(0x08, u64::from(ZERO_RTT_MAX_BIDI_STREAMS));
    put(0x20, u64::from(ZERO_RTT_MAX_DATAGRAM_FRAME));
    out
}

pub(crate) fn encode_payload(
    prefix: &[u8],
    transport_parameters: &[u8],
    application: &[u8],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(prefix.len() + 2 + transport_parameters.len() + application.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(&(transport_parameters.len() as u16).to_be_bytes());
    out.extend_from_slice(transport_parameters);
    out.extend_from_slice(application);
    out
}

pub(crate) fn decode_payload(payload: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len_bytes, rest) = payload.split_first_chunk::<2>()?;
    let len = u16::from_be_bytes(*len_bytes) as usize;
    rest.split_at_checked(len)
}

pub(crate) struct ClientCrypto {
    pub(crate) server_public: ServerPublicKey,
    pub(crate) deployment: Deployment,
    pub(crate) user_key: UserKey,
    pub(crate) cipher: BudCipher,
    pub(crate) client_hello: Vec<u8>,
    pub(crate) timestamp: u32,
    pub(crate) outcome: Arc<ClientOutcome>,
    pub(crate) hop: Option<Arc<HopShared>>,
}

impl qcrypto::ClientConfig for ClientCrypto {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        _server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        Ok(Box::new(self.session(version, params)?))
    }
}

impl ClientCrypto {
    pub(crate) fn session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Result<BudSession, ConnectError> {
        if version != BUD_VERSION {
            return Err(ConnectError::UnsupportedVersion);
        }
        let mut raw_params = Vec::new();
        params.write(&mut raw_params);
        let payload = encode_payload(&[], &raw_params, &self.client_hello);
        let eph =
            random_array().map_err(|e| ConnectError::InvalidServerName(format!("bud rng: {e}")))?;
        let (handshake, first_message) = ClientHandshake::start(
            &self.server_public,
            &self.user_key,
            self.cipher.id(),
            self.timestamp,
            &payload,
            eph,
        )
        .map_err(|e| ConnectError::InvalidServerName(format!("bud handshake setup: {e}")))?;
        let fixed_bytes = zero_rtt_parameters();
        let fixed_params = TransportParameters::read(Side::Client, &mut fixed_bytes.as_slice())
            .map_err(|_| ConnectError::UnsupportedVersion)?;
        Ok(BudSession {
            side: Side::Client,
            deployment: self.deployment.clone(),
            cipher: self.cipher,
            stage: Stage::Hello,
            incoming: Vec::new(),
            secrets: None,
            exporter: None,
            next_secrets: None,
            handshake_seen: Arc::new(AtomicBool::new(false)),
            hop: self.hop.clone(),
            prev_remote: None,
            peer_finish: None,
            finish_received: Vec::new(),
            peer_finished: false,
            peer_params: None,
            role: Role::Client {
                config: self,
                first_message: Some(first_message),
                handshake: Some(handshake),
                fixed_params: Box::new(fixed_params),
            },
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Hello,
    HandshakeKeys,
    DataKeys,
    Done,
}

#[cfg(test)]
use super::crypto::ServerKeys;

#[cfg(test)]
type UserLookup = Arc<dyn Fn(&[u8; 8]) -> Option<UserKey> + Send + Sync>;

enum Role {
    Client {
        config: Arc<ClientCrypto>,
        first_message: Option<Vec<u8>>,
        handshake: Option<ClientHandshake>,
        fixed_params: Box<TransportParameters>,
    },
    #[cfg(test)]
    Server {
        reply: Option<Vec<u8>>,
        early_secret: Option<[u8; HASH_LEN]>,
        accept_early: bool,
        server_params: Box<TransportParameters>,
        settings: Vec<u8>,
        key_pair: ServerKeys,
        stand_in: [u8; 32],
        users: UserLookup,
    },
}

fn protocol_violation(reason: &str) -> TransportError {
    TransportError {
        code: TransportErrorCode::PROTOCOL_VIOLATION,
        frame: None,
        reason: reason.into(),
    }
}

pub(crate) struct BudSession {
    side: Side,
    deployment: Deployment,
    cipher: BudCipher,
    stage: Stage,
    incoming: Vec<u8>,
    secrets: Option<TrafficSecrets>,
    exporter: Option<[u8; HASH_LEN]>,
    next_secrets: Option<([u8; HASH_LEN], [u8; HASH_LEN])>,
    handshake_seen: Arc<AtomicBool>,
    hop: Option<Arc<HopShared>>,
    prev_remote: Option<BudPacketKey>,
    peer_finish: Option<[u8; FINISH_LEN]>,
    finish_received: Vec<u8>,
    peer_finished: bool,
    peer_params: Option<TransportParameters>,
    role: Role,
}

impl BudSession {
    #[cfg(test)]
    pub(crate) fn new_server(
        deployment: Deployment,
        accept_early: bool,
        server_params: TransportParameters,
        settings: Vec<u8>,
        key_pair: ServerKeys,
        users: UserLookup,
    ) -> Self {
        let stand_in = random_array().unwrap_or([1u8; 32]);
        Self {
            side: Side::Server,
            deployment,
            cipher: BudCipher::Aes128Gcm,
            stage: Stage::Hello,
            incoming: Vec::new(),
            secrets: None,
            exporter: None,
            next_secrets: None,
            handshake_seen: Arc::new(AtomicBool::new(false)),
            hop: None,
            prev_remote: None,
            peer_finish: None,
            finish_received: Vec::new(),
            peer_finished: false,
            peer_params: None,
            role: Role::Server {
                reply: None,
                early_secret: None,
                accept_early,
                server_params: Box::new(server_params),
                settings,
                key_pair,
                stand_in,
                users,
            },
        }
    }

    fn client_finish(&mut self, expected: usize) -> Result<(), TransportError> {
        #[cfg_attr(
            not(test),
            allow(irrefutable_let_patterns, reason = "Role::Server is test-only")
        )]
        let Role::Client {
            config, handshake, ..
        } = &mut self.role
        else {
            return Err(protocol_violation("unexpected role"));
        };
        let Some(hs) = handshake.take() else {
            return Err(protocol_violation("duplicate message 2"));
        };
        let buf = self
            .incoming
            .get(..expected)
            .ok_or_else(|| protocol_violation("short message 2"))?;
        let (plaintext, secrets) = hs
            .finish(buf)
            .map_err(|_| protocol_violation("handshake authentication failed"))?;
        let (&flags, body) = plaintext
            .split_first()
            .ok_or_else(|| protocol_violation("empty server payload"))?;
        let (mut raw_params, settings) =
            decode_payload(body).ok_or_else(|| protocol_violation("malformed server payload"))?;
        if settings.len() > MAX_SERVER_SETTINGS {
            return Err(protocol_violation("server settings too long"));
        }
        let params = TransportParameters::read(Side::Client, &mut raw_params)
            .map_err(|_| protocol_violation("invalid server transport parameters"))?;
        let zero_rtt = flags & SERVER_FLAG_EARLY_DATA != 0;
        let _ = config.outcome.zero_rtt.set(zero_rtt);
        let _ = config.outcome.settings.set(settings.to_vec());
        self.peer_params = Some(params);
        self.peer_finish = Some(secrets.finish_server);
        self.secrets = Some(secrets);
        self.stage = Stage::HandshakeKeys;
        Ok(())
    }

    #[cfg(test)]
    fn server_accept(&mut self, expected: usize) -> Result<(), TransportError> {
        use super::crypto::{Message1, ServerHandshake};

        let Role::Server {
            reply,
            early_secret,
            accept_early,
            server_params,
            settings,
            key_pair,
            stand_in,
            users,
        } = &mut self.role
        else {
            return Err(protocol_violation("unexpected role"));
        };
        let buf = self
            .incoming
            .get(..expected)
            .ok_or_else(|| protocol_violation("short message 1"))?;
        let parsed = Message1::parse(buf).map_err(|_| protocol_violation("bad message 1"))?;
        let hs = ServerHandshake::read(key_pair, &parsed, stand_in, |uid| users(uid))
            .map_err(|_| protocol_violation("client rejected"))?;
        self.cipher =
            BudCipher::from_id(hs.flags).ok_or_else(|| protocol_violation("unknown cipher"))?;
        let (mut raw_params, _hello) =
            decode_payload(&hs.payload).ok_or_else(|| protocol_violation("bad client payload"))?;
        let client_params = TransportParameters::read(Side::Server, &mut raw_params)
            .map_err(|_| protocol_violation("bad client transport parameters"))?;
        self.peer_params = Some(client_params);
        if *accept_early {
            *early_secret = Some(*hs.early_secret());
        }
        let flags = if *accept_early {
            SERVER_FLAG_EARLY_DATA
        } else {
            0
        };
        let mut local_raw = Vec::new();
        server_params.write(&mut local_raw);
        let payload = encode_payload(&[flags], &local_raw, settings);
        let eph = random_array().map_err(|_| protocol_violation("rng failed"))?;
        let (msg2, secrets) = hs
            .respond(&payload, eph)
            .map_err(|_| protocol_violation("cannot respond"))?;
        *reply = Some(msg2);
        self.peer_finish = Some(secrets.finish_client);
        self.secrets = Some(secrets);
        self.stage = Stage::HandshakeKeys;
        Ok(())
    }

    fn read_finish(&mut self, buf: &[u8]) -> Result<(), TransportError> {
        if !self.handshake_seen.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.peer_finish.is_none() || self.finish_received.len() + buf.len() > FINISH_LEN {
            return Err(protocol_violation("unexpected handshake data"));
        }
        self.finish_received.extend_from_slice(buf);
        if self.finish_received.len() < FINISH_LEN {
            return Ok(());
        }
        let matches = self.peer_finish.take().is_some_and(|mut expected| {
            let ok = ct_eq(&self.finish_received, &expected);
            expected.zeroize();
            ok
        });
        self.finish_received.zeroize();
        if !matches {
            return Err(protocol_violation("finish tag rejected"));
        }
        self.peer_finished = true;
        match &mut self.role {
            Role::Client { config, .. } => {
                config.outcome.peer_finished.store(true, Ordering::Release);
            }
            #[cfg(test)]
            Role::Server { early_secret, .. } => {
                if let Some(mut s) = early_secret.take() {
                    s.zeroize();
                }
            }
        }
        Ok(())
    }
}

impl Session for BudSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        initial_keys(&self.deployment, dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if self.stage == Stage::Hello {
            return None;
        }
        Some(Box::new(()))
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        match &self.role {
            Role::Client { handshake, .. } => {
                let hs = handshake.as_ref()?;
                Some(early_keys(self.cipher, Side::Client, hs.early_secret()))
            }
            #[cfg(test)]
            Role::Server { early_secret, .. } => {
                let secret = early_secret.as_ref()?;
                Some(early_keys(self.cipher, Side::Server, secret))
            }
        }
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match &self.role {
            Role::Client { config, .. } if self.stage != Stage::Hello => {
                config.outcome.zero_rtt.get().copied()
            }
            _ => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        !self.peer_finished
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        match self.stage {
            Stage::Hello => {
                self.incoming.extend_from_slice(buf);
                let expected = match self.side {
                    Side::Client => message2_len(&self.incoming),
                    Side::Server => message1_len(&self.incoming),
                }
                .map_err(|_| protocol_violation("malformed handshake message"))?;
                let Some(expected) = expected.filter(|len| self.incoming.len() >= *len) else {
                    return Ok(false);
                };
                match self.side {
                    Side::Client => self.client_finish(expected)?,
                    #[cfg(test)]
                    Side::Server => self.server_accept(expected)?,
                    #[cfg(not(test))]
                    Side::Server => return Err(protocol_violation("server unsupported")),
                }
                self.incoming = Vec::new();
                Ok(true)
            }
            Stage::HandshakeKeys | Stage::DataKeys | Stage::Done => {
                self.read_finish(buf)?;
                Ok(false)
            }
        }
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        match (&self.role, self.peer_params) {
            (_, Some(params)) => Ok(Some(params)),
            (Role::Client { fixed_params, .. }, None) => Ok(Some(**fixed_params)),
            #[cfg(test)]
            (Role::Server { .. }, None) => Ok(None),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let first_message = match &mut self.role {
            Role::Client { first_message, .. } => first_message.take(),
            #[cfg(test)]
            Role::Server { .. } => None,
        };
        if let Some(msg) = first_message {
            buf.extend_from_slice(&msg);
            return None;
        }
        match self.stage {
            Stage::Hello | Stage::Done => None,
            Stage::HandshakeKeys => {
                #[cfg(test)]
                if let Role::Server { reply, .. } = &mut self.role {
                    buf.extend_from_slice(&reply.take()?);
                }
                let secrets = self.secrets.as_ref()?;
                self.stage = Stage::DataKeys;
                let mut out = keys(
                    self.cipher,
                    self.side,
                    Level::Short,
                    &secrets.handshake_client,
                    &secrets.handshake_server,
                );
                let remote_s = match self.side {
                    Side::Client => &secrets.handshake_server,
                    Side::Server => &secrets.handshake_client,
                };
                out.header.local = Box::new(BudHeaderKey::new(
                    self.cipher,
                    match self.side {
                        Side::Client => &secrets.handshake_client,
                        Side::Server => &secrets.handshake_server,
                    },
                    Padding::Wide,
                ));
                let mut remote_pkt = BudPacketKey::new(self.cipher, remote_s)
                    .with_handshake_seen(self.handshake_seen.clone());
                if let Some(hop) = &self.hop {
                    remote_pkt = remote_pkt.with_hop_hook(HopHook::new(
                        hop.clone(),
                        Some(self.handshake_seen.clone()),
                    ));
                }
                out.packet.remote = Box::new(remote_pkt);
                Some(out)
            }
            Stage::DataKeys => {
                if self.side.is_client() && !self.peer_finished {
                    return None;
                }
                let secrets = self.secrets.take()?;
                buf.extend_from_slice(match self.side {
                    Side::Client => &secrets.finish_client,
                    Side::Server => &secrets.finish_server,
                });
                self.stage = Stage::Done;
                self.next_secrets = Some((
                    next_secret(&secrets.app_client),
                    next_secret(&secrets.app_server),
                ));
                self.exporter = Some(secrets.exporter);
                let mut out = keys(
                    self.cipher,
                    self.side,
                    Level::Short,
                    &secrets.app_client,
                    &secrets.app_server,
                );
                if let Some(hop) = &self.hop {
                    let remote_s = match self.side {
                        Side::Client => &secrets.app_server,
                        Side::Server => &secrets.app_client,
                    };
                    self.prev_remote = Some(
                        BudPacketKey::new(self.cipher, remote_s)
                            .with_hop_hook(HopHook::new(hop.clone(), None)),
                    );
                    out.packet.remote = Box::new(
                        BudPacketKey::new(self.cipher, remote_s)
                            .with_hop_hook(HopHook::new(hop.clone(), None)),
                    );
                }
                Some(out)
            }
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let (client, server) = self.next_secrets.as_mut()?;
        let mut out = packet_keys(self.cipher, self.side, client, server);
        if let Some(hop) = &self.hop {
            let remote_s = match self.side {
                Side::Client => &*server,
                Side::Server => &*client,
            };
            let mut key = BudPacketKey::new(self.cipher, remote_s)
                .with_hop_hook(HopHook::new(hop.clone(), None));
            if let Some(prev) = self.prev_remote.take() {
                key = key.with_previous(prev);
            }
            self.prev_remote = Some(
                BudPacketKey::new(self.cipher, remote_s)
                    .with_hop_hook(HopHook::new(hop.clone(), None)),
            );
            out.remote = Box::new(key);
        }
        let next_c = next_secret(client);
        let next_s = next_secret(server);
        client.zeroize();
        server.zeroize();
        *client = next_c;
        *server = next_s;
        Some(out)
    }

    fn is_valid_retry(
        &self,
        _orig_dst_cid: &ConnectionId,
        _header: &[u8],
        _payload: &[u8],
    ) -> bool {
        false
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let exporter = match (&self.exporter, &self.secrets) {
            (Some(exp), _) => exp,
            (None, Some(sec)) => &sec.exporter,
            (None, None) => return Err(ExportKeyingMaterialError),
        };
        if output.len() > 255 * HASH_LEN
            || label.len() > usize::from(u16::MAX)
            || context.len() > usize::from(u16::MAX)
        {
            return Err(ExportKeyingMaterialError);
        }
        for (index, chunk) in output.chunks_mut(HASH_LEN).enumerate() {
            let mut block = hmac(
                exporter,
                &[
                    &(label.len() as u16).to_be_bytes(),
                    label,
                    &(context.len() as u16).to_be_bytes(),
                    context,
                    &[index as u8 + 1],
                ],
            );
            if let Some(slice) = block.get(..chunk.len()) {
                chunk.copy_from_slice(slice);
            }
            block.zeroize();
        }
        Ok(())
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }
}

impl Drop for BudSession {
    fn drop(&mut self) {
        if let Some((client, server)) = self.next_secrets.as_mut() {
            client.zeroize();
            server.zeroize();
        }
        if let Some(exporter) = self.exporter.as_mut() {
            exporter.zeroize();
        }
        if let Some(expected) = self.peer_finish.as_mut() {
            expected.zeroize();
        }
        self.finish_received.zeroize();
        #[cfg(test)]
        if let Role::Server {
            early_secret: Some(s),
            ..
        } = &mut self.role
        {
            s.zeroize();
        }
    }
}

pub(crate) struct ResetKey([u8; HASH_LEN]);

impl ResetKey {
    pub(crate) fn random() -> Self {
        Self(random_array().unwrap_or([0u8; HASH_LEN]))
    }
}

impl Drop for ResetKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl HmacKey for ResetKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let mac = hmac(&self.0, &[data]);
        if let Some(slice) = mac.get(..signature_out.len()) {
            signature_out.copy_from_slice(slice);
        }
    }

    fn signature_len(&self) -> usize {
        HASH_LEN
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let mac = hmac(&self.0, &[data]);
        if signature.len() == HASH_LEN && ct_eq(&mac, signature) {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

pub(crate) struct ZeroCidGenerator;

impl ConnectionIdGenerator for ZeroCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        ConnectionId::new(&[])
    }

    fn cid_len(&self) -> usize {
        0
    }

    fn cid_lifetime(&self) -> Option<std::time::Duration> {
        None
    }

    fn validate(&self, cid: &ConnectionId) -> Result<(), InvalidCid> {
        if cid.is_empty() {
            Ok(())
        } else {
            Err(InvalidCid)
        }
    }
}

#[cfg(test)]
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct TokenKey([u8; HASH_LEN]);

#[cfg(test)]
impl TokenKey {
    pub(crate) fn random() -> Self {
        Self(random_array().unwrap_or([0u8; HASH_LEN]))
    }
}

#[cfg(test)]
impl HandshakeTokenKey for TokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn AeadKey> {
        let mut key = kdf1(&self.0, &[LABEL_BUD_TOKEN, random_bytes]);
        let aead = TokenAead(ChaCha20Poly1305::new((&key).into()));
        key.zeroize();
        Box::new(aead)
    }
}

#[cfg(test)]
struct TokenAead(ChaCha20Poly1305);

#[cfg(test)]
impl AeadKey for TokenAead {
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), CryptoError> {
        let tag = self
            .0
            .encrypt_inout_detached(
                &[0u8; 12].into(),
                additional_data,
                data.as_mut_slice().into(),
            )
            .map_err(|_| CryptoError)?;
        data.extend_from_slice(&tag);
        Ok(())
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        let plain_len = data.len().checked_sub(TAG_LEN).ok_or(CryptoError)?;
        let (plain, tag_slice) = data.split_at_mut_checked(plain_len).ok_or(CryptoError)?;
        let tag: [u8; TAG_LEN] = (&*tag_slice).try_into().map_err(|_| CryptoError)?;
        self.0
            .decrypt_inout_detached(
                &[0u8; 12].into(),
                additional_data,
                plain.into(),
                (&tag).into(),
            )
            .map_err(|_| CryptoError)?;
        Ok(plain)
    }
}
