use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit as _};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use blake2::{Blake2s256, Digest};
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::AeadInOut;
use std::fmt;
use std::io;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub(crate) const BUD_VERSION: u32 = 0x4275_6401;
pub(crate) const KEY_LEN: usize = 32;
pub(crate) const HASH_LEN: usize = 32;
pub(crate) const AEAD_KEY_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const TAG_LEN: usize = 16;
pub(crate) const UID_LEN: usize = 8;
pub(crate) const MIN_USER_SECRET_LEN: usize = 16;
pub(crate) const FINISH_LEN: usize = 16;
pub(crate) const MASK_KEY_LEN: usize = 16;
pub(crate) const MAX_PAYLOAD_LEN: usize = 1024;
pub(crate) const MIN_SEALED_LEN: usize = TAG_LEN;
pub(crate) const MAX_SEALED_LEN: usize = MAX_PAYLOAD_LEN + TAG_LEN;
pub(crate) const MSG1_FIXED_LEN: usize = 4 + KEY_LEN + (UID_LEN + 2 + TAG_LEN) + 2;
pub(crate) const MSG2_FIXED_LEN: usize = KEY_LEN + 2;
pub(crate) const MAX_CLIENT_HELLO: usize = 512;
pub(crate) const MAX_SERVER_SETTINGS: usize = 512;
const HMAC_BLOCK_LEN: usize = 64;
const IPAD_BYTE: u8 = 0x36;
const OPAD_BYTE: u8 = 0x5c;

const NOISE_PROTOCOL: &[u8] = b"Bud_NKhpsk_25519_ChaChaPoly_BLAKE2s";
const LABEL_PROLOGUE: &[u8] = b"bud prologue";
const LABEL_H3_PROLOGUE: &[u8] = b"bud h3 prologue";
const LABEL_ZERO_RTT: &[u8] = b"bud 0rtt";
const LABEL_HS_CLIENT: &[u8] = b"bud hs c";
const LABEL_HS_SERVER: &[u8] = b"bud hs s";
const LABEL_APP_CLIENT: &[u8] = b"bud app c";
const LABEL_APP_SERVER: &[u8] = b"bud app s";
const LABEL_EXPORTER: &[u8] = b"bud exp";
const LABEL_FIN_CLIENT: &[u8] = b"bud fin c";
const LABEL_FIN_SERVER: &[u8] = b"bud fin s";
const LABEL_UID: &[u8] = b"bud uid";
const LABEL_USER_KEY: &[u8] = b"bud user key";
const LABEL_DEPLOY: &[u8] = b"bud deploy";
const LABEL_MASK: &[u8] = b"bud mask";
const LABEL_INITIAL: &[u8] = b"bud initial";

#[derive(Debug, thiserror::Error)]
pub(crate) enum BudError {
    #[error("bud invalid key")]
    InvalidKey,
    #[error("bud user secret must be at least 16 bytes")]
    InvalidSecretLength,
    #[error("bud configuration error: {0}")]
    Config(&'static str),
    #[error("bud handshake failed: {0}")]
    Handshake(&'static str),
    #[error("bud HTTP/3 auth failed: {0}")]
    Http3(&'static str),
    #[error("bud HTTP/3 auth refused with status {0}")]
    Refused(u16),
    #[error("bud UDP relay disabled")]
    UdpDisabled,
    #[error("bud invalid destination address")]
    InvalidAddress,
    #[error("bud remote refused connection: {0}")]
    TargetRefused(String),
    #[error("bud TLS error: {0}")]
    Tls(#[from] concord_tls::TlsError),
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl From<BudError> for io::Error {
    fn from(err: BudError) -> Self {
        match err {
            BudError::Io(io) => io,
            BudError::TargetRefused(msg) => concord_common::CoreError::TargetRefused(msg).into(),
            other => io::Error::other(other),
        }
    }
}

pub(crate) fn random_array<const N: usize>() -> Result<[u8; N], BudError> {
    let mut out = [0u8; N];
    aws_lc_rs::rand::fill(&mut out).map_err(|_| BudError::Handshake("random generation failed"))?;
    Ok(out)
}

pub(crate) fn hash(parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut hasher = Blake2s256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub(crate) fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut k_pad = [0u8; HMAC_BLOCK_LEN];
    if key.len() > HMAC_BLOCK_LEN {
        let hashed = hash(&[key]);
        if let Some(dst) = k_pad.get_mut(..HASH_LEN) {
            dst.copy_from_slice(&hashed);
        }
    } else if let Some(dst) = k_pad.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }

    let mut ipad = [IPAD_BYTE; HMAC_BLOCK_LEN];
    let mut opad = [OPAD_BYTE; HMAC_BLOCK_LEN];
    for ((in_b, out_b), &k) in ipad.iter_mut().zip(opad.iter_mut()).zip(k_pad.iter()) {
        *in_b ^= k;
        *out_b ^= k;
    }

    let mut inner_hasher = Blake2s256::new();
    inner_hasher.update(ipad);
    for part in parts {
        inner_hasher.update(part);
    }
    let mut inner: [u8; HASH_LEN] = inner_hasher.finalize().into();

    let out = hash(&[&opad, &inner]);
    k_pad.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner.zeroize();
    out
}

pub(crate) fn kdf1(key: &[u8], parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut temp = hmac(key, parts);
    let out = hmac(&temp, &[&[1]]);
    temp.zeroize();
    out
}

pub(crate) fn kdf2(key: &[u8], ikm: &[u8]) -> ([u8; HASH_LEN], [u8; HASH_LEN]) {
    let mut temp = hmac(key, &[ikm]);
    let o1 = hmac(&temp, &[&[1]]);
    let o2 = hmac(&temp, &[&o1, &[2]]);
    temp.zeroize();
    (o1, o2)
}

pub(crate) fn kdf3(key: &[u8], ikm: &[u8]) -> ([u8; HASH_LEN], [u8; HASH_LEN], [u8; HASH_LEN]) {
    let mut temp = hmac(key, &[ikm]);
    let o1 = hmac(&temp, &[&[1]]);
    let o2 = hmac(&temp, &[&o1, &[2]]);
    let o3 = hmac(&temp, &[&o2, &[3]]);
    temp.zeroize();
    (o1, o2, o3)
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

pub(crate) fn x25519_public(secret: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let sk = gotatun::x25519::StaticSecret::from(*secret);
    let pk = gotatun::x25519::PublicKey::from(&sk);
    pk.to_bytes()
}

pub(crate) fn dh(secret: &[u8; KEY_LEN], public: &[u8; KEY_LEN]) -> Option<[u8; KEY_LEN]> {
    let sk = gotatun::x25519::StaticSecret::from(*secret);
    let pk = gotatun::x25519::PublicKey::from(*public);
    let shared = sk.diffie_hellman(&pk);
    let bytes = *shared.as_bytes();
    if ct_eq(&bytes, &[0u8; KEY_LEN]) {
        None
    } else {
        Some(bytes)
    }
}

pub(crate) fn seal(key: &[u8; AEAD_KEY_LEN], ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let aead = ChaCha20Poly1305::new(key.into());
    let mut out = plaintext.to_vec();
    let tag = aead
        .encrypt_inout_detached(&[0u8; NONCE_LEN].into(), ad, out.as_mut_slice().into())
        .unwrap_or_else(|_| [0u8; TAG_LEN].into());
    out.extend_from_slice(&tag);
    out
}

pub(crate) fn open(key: &[u8; AEAD_KEY_LEN], ad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let payload_len = sealed.len().checked_sub(TAG_LEN)?;
    let (cipher_slice, tag_slice) = sealed.split_at_checked(payload_len)?;
    let tag: [u8; TAG_LEN] = tag_slice.try_into().ok()?;
    let mut buf = cipher_slice.to_vec();
    let aead = ChaCha20Poly1305::new(key.into());
    if aead
        .decrypt_inout_detached(
            &[0u8; NONCE_LEN].into(),
            ad,
            buf.as_mut_slice().into(),
            (&tag).into(),
        )
        .is_err()
    {
        buf.zeroize();
        return None;
    }
    Some(buf)
}

pub(crate) fn aes128_ecb_block(key: &[u8; MASK_KEY_LEN], input: &[u8; TAG_LEN]) -> [u8; TAG_LEN] {
    let cipher = Aes128::new(key.into());
    let mut block = aes::cipher::Block::<Aes128>::from(*input);
    cipher.encrypt_block(&mut block);
    block.into()
}

fn decode_key_32(text: &str) -> Result<[u8; KEY_LEN], BudError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(text.as_bytes())
        .map_err(|_| BudError::InvalidKey)?;
    let arr: [u8; KEY_LEN] = decoded.try_into().map_err(|_| BudError::InvalidKey)?;
    Ok(arr)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ServerPublicKey([u8; KEY_LEN]);

impl ServerPublicKey {
    pub(crate) fn from_base64(text: &str) -> Result<Self, BudError> {
        Ok(Self(decode_key_32(text)?))
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for ServerPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ServerPublicKey")
            .field(&URL_SAFE_NO_PAD.encode(self.0))
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub(crate) struct UserKey([u8; KEY_LEN]);

impl UserKey {
    pub(crate) fn from_base64(text: &str) -> Result<Self, BudError> {
        Ok(Self(decode_key_32(text)?))
    }

    pub(crate) fn from_secret(secret: &str) -> Result<Self, BudError> {
        if secret.len() < MIN_USER_SECRET_LEN {
            return Err(BudError::InvalidSecretLength);
        }
        Ok(Self(hash(&[LABEL_USER_KEY, &[0], secret.as_bytes()])))
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub(crate) fn uid(&self, server: &ServerPublicKey) -> [u8; UID_LEN] {
        let digest = hash(&[&self.0, server.as_bytes(), LABEL_UID]);
        let mut uid = [0u8; UID_LEN];
        uid.copy_from_slice(&digest[..UID_LEN]);
        uid
    }
}

impl fmt::Debug for UserKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserKey(<redacted>)")
    }
}

#[derive(Clone)]
pub(crate) struct Deployment {
    key: [u8; HASH_LEN],
    mask: [u8; MASK_KEY_LEN],
}

impl Drop for Deployment {
    fn drop(&mut self) {
        self.key.zeroize();
        self.mask.zeroize();
    }
}

impl Deployment {
    pub(crate) fn new(server: &ServerPublicKey) -> Self {
        let key = hash(&[server.as_bytes(), LABEL_DEPLOY]);
        let full_mask = kdf1(&key, &[LABEL_MASK]);
        let mut mask = [0u8; MASK_KEY_LEN];
        mask.copy_from_slice(&full_mask[..MASK_KEY_LEN]);
        Self { key, mask }
    }

    pub(crate) fn mask_key(&self) -> &[u8; MASK_KEY_LEN] {
        &self.mask
    }

    pub(crate) fn initial_secret(&self, dst_cid: &[u8]) -> [u8; HASH_LEN] {
        kdf1(&self.key, &[LABEL_INITIAL, dst_cid])
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct TrafficSecrets {
    pub(crate) handshake_client: [u8; HASH_LEN],
    pub(crate) handshake_server: [u8; HASH_LEN],
    pub(crate) app_client: [u8; HASH_LEN],
    pub(crate) app_server: [u8; HASH_LEN],
    pub(crate) exporter: [u8; HASH_LEN],
    pub(crate) finish_client: [u8; FINISH_LEN],
    pub(crate) finish_server: [u8; FINISH_LEN],
}

fn initial_state() -> ([u8; HASH_LEN], [u8; HASH_LEN]) {
    let ck = hash(&[NOISE_PROTOCOL]);
    (ck, ck)
}

fn mix_hash(h: &mut [u8; HASH_LEN], data: &[u8]) {
    *h = hash(&[h, data]);
}

fn stealth_prologue(server_public: &ServerPublicKey, ts: u32) -> ([u8; HASH_LEN], [u8; HASH_LEN]) {
    let (ck, ck_init) = initial_state();
    let mut h = hash(&[
        &ck_init,
        LABEL_PROLOGUE,
        &BUD_VERSION.to_be_bytes(),
        server_public.as_bytes(),
        &ts.to_be_bytes(),
    ]);
    mix_hash(&mut h, server_public.as_bytes());
    (ck, h)
}

fn h3_prologue(
    server_public: &ServerPublicKey,
    ekm: &[u8; HASH_LEN],
    path: &[u8],
) -> ([u8; HASH_LEN], [u8; HASH_LEN]) {
    let (ck, ck_init) = initial_state();
    let path_len = (path.len() as u16).to_be_bytes();
    let mut h = hash(&[
        &ck_init,
        LABEL_H3_PROLOGUE,
        server_public.as_bytes(),
        ekm,
        &path_len,
        path,
    ]);
    mix_hash(&mut h, server_public.as_bytes());
    (ck, h)
}

fn derive_secrets(ck: &[u8; HASH_LEN], h: &[u8; HASH_LEN]) -> TrafficSecrets {
    let hs_c = kdf1(ck, &[h, LABEL_HS_CLIENT]);
    let hs_s = kdf1(ck, &[h, LABEL_HS_SERVER]);
    let app_c = kdf1(ck, &[h, LABEL_APP_CLIENT]);
    let app_s = kdf1(ck, &[h, LABEL_APP_SERVER]);
    let exporter = kdf1(ck, &[h, LABEL_EXPORTER]);
    let fin_c_full = kdf1(ck, &[h, LABEL_FIN_CLIENT]);
    let fin_s_full = kdf1(ck, &[h, LABEL_FIN_SERVER]);
    let mut fin_c = [0u8; FINISH_LEN];
    let mut fin_s = [0u8; FINISH_LEN];
    fin_c.copy_from_slice(&fin_c_full[..FINISH_LEN]);
    fin_s.copy_from_slice(&fin_s_full[..FINISH_LEN]);
    TrafficSecrets {
        handshake_client: hs_c,
        handshake_server: hs_s,
        app_client: app_c,
        app_server: app_s,
        exporter,
        finish_client: fin_c,
        finish_server: fin_s,
    }
}

pub(crate) fn message1_len(buf: &[u8]) -> Result<Option<usize>, BudError> {
    if buf.len() < MSG1_FIXED_LEN {
        return Ok(None);
    }
    let Some(len_bytes) = buf.get(MSG1_FIXED_LEN - 2..MSG1_FIXED_LEN) else {
        return Ok(None);
    };
    let Some((&[b0, b1], _)) = len_bytes.split_first_chunk() else {
        return Ok(None);
    };
    let len = u16::from_be_bytes([b0, b1]) as usize;
    if !(MIN_SEALED_LEN..=MAX_SEALED_LEN).contains(&len) {
        return Err(BudError::Handshake("invalid message 1 length"));
    }
    Ok(Some(MSG1_FIXED_LEN + len))
}

pub(crate) fn message2_len(buf: &[u8]) -> Result<Option<usize>, BudError> {
    if buf.len() < MSG2_FIXED_LEN {
        return Ok(None);
    }
    let Some(len_bytes) = buf.get(KEY_LEN..MSG2_FIXED_LEN) else {
        return Ok(None);
    };
    let Some((&[b0, b1], _)) = len_bytes.split_first_chunk() else {
        return Ok(None);
    };
    let len = u16::from_be_bytes([b0, b1]) as usize;
    if !(MIN_SEALED_LEN..=MAX_SEALED_LEN).contains(&len) {
        return Err(BudError::Handshake("invalid message 2 length"));
    }
    Ok(Some(MSG2_FIXED_LEN + len))
}

pub(crate) struct ClientHandshake {
    ephemeral_secret: [u8; KEY_LEN],
    ck: [u8; HASH_LEN],
    h: [u8; HASH_LEN],
    early_secret: [u8; HASH_LEN],
}

impl Drop for ClientHandshake {
    fn drop(&mut self) {
        self.ephemeral_secret.zeroize();
        self.ck.zeroize();
        self.h.zeroize();
        self.early_secret.zeroize();
    }
}

impl ClientHandshake {
    pub(crate) fn start(
        server_public: &ServerPublicKey,
        user_key: &UserKey,
        flags: u16,
        ts: u32,
        payload: &[u8],
        ephemeral_secret: [u8; KEY_LEN],
    ) -> Result<(Self, Vec<u8>), BudError> {
        let (ck, h) = stealth_prologue(server_public, ts);
        Self::build(
            server_public,
            user_key,
            flags,
            ts,
            payload,
            ephemeral_secret,
            ck,
            h,
        )
    }

    pub(crate) fn start_h3(
        server_public: &ServerPublicKey,
        user_key: &UserKey,
        ekm: &[u8; HASH_LEN],
        path: &[u8],
        payload: &[u8],
        ephemeral_secret: [u8; KEY_LEN],
    ) -> Result<(Self, Vec<u8>), BudError> {
        let (ck, h) = h3_prologue(server_public, ekm, path);
        Self::build(
            server_public,
            user_key,
            0,
            0,
            payload,
            ephemeral_secret,
            ck,
            h,
        )
    }

    #[expect(clippy::too_many_arguments, reason = "Noise message 1 inputs")]
    fn build(
        server_public: &ServerPublicKey,
        user_key: &UserKey,
        flags: u16,
        ts: u32,
        payload: &[u8],
        ephemeral_secret: [u8; KEY_LEN],
        mut ck: [u8; HASH_LEN],
        mut h: [u8; HASH_LEN],
    ) -> Result<(Self, Vec<u8>), BudError> {
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(BudError::Handshake("client payload exceeds 1024 bytes"));
        }
        let e_c = x25519_public(&ephemeral_secret);
        mix_hash(&mut h, &e_c);
        ck = kdf1(&ck, &[&e_c]);
        let mut shared = dh(&ephemeral_secret, server_public.as_bytes())
            .ok_or(BudError::Handshake("invalid server public key"))?;
        let (next_ck, mut k1) = kdf2(&ck, &shared);
        shared.zeroize();
        ck = next_ck;

        let mut hint_plain = [0u8; UID_LEN + 2];
        hint_plain[..UID_LEN].copy_from_slice(&user_key.uid(server_public));
        hint_plain[UID_LEN..].copy_from_slice(&flags.to_be_bytes());
        let hint = seal(&k1, &h, &hint_plain);
        k1.zeroize();
        mix_hash(&mut h, &hint);

        let (next_ck, mut t, mut k2) = kdf3(&ck, user_key.as_bytes());
        ck = next_ck;
        mix_hash(&mut h, &t);
        t.zeroize();

        let sealed1 = seal(&k2, &h, payload);
        k2.zeroize();
        mix_hash(&mut h, &sealed1);

        let early_secret = kdf1(&ck, &[&h, LABEL_ZERO_RTT]);
        let mut message = Vec::with_capacity(MSG1_FIXED_LEN + sealed1.len());
        message.extend_from_slice(&ts.to_be_bytes());
        message.extend_from_slice(&e_c);
        message.extend_from_slice(&hint);
        message.extend_from_slice(&(sealed1.len() as u16).to_be_bytes());
        message.extend_from_slice(&sealed1);

        Ok((
            Self {
                ephemeral_secret,
                ck,
                h,
                early_secret,
            },
            message,
        ))
    }

    pub(crate) fn early_secret(&self) -> &[u8; HASH_LEN] {
        &self.early_secret
    }

    pub(crate) fn finish(mut self, message2: &[u8]) -> Result<(Vec<u8>, TrafficSecrets), BudError> {
        let expected = message2_len(message2)?.ok_or(BudError::Handshake("truncated message 2"))?;
        if message2.len() != expected {
            return Err(BudError::Handshake("trailing bytes after message 2"));
        }
        let e_s_slice = message2
            .get(..KEY_LEN)
            .ok_or(BudError::Handshake("missing server ephemeral key"))?;
        let e_s: [u8; KEY_LEN] = e_s_slice
            .try_into()
            .map_err(|_| BudError::Handshake("bad server ephemeral key"))?;
        let sealed2 = message2
            .get(MSG2_FIXED_LEN..expected)
            .ok_or(BudError::Handshake("missing message 2 ciphertext"))?;

        mix_hash(&mut self.h, &e_s);
        self.ck = kdf1(&self.ck, &[&e_s]);
        let mut shared = dh(&self.ephemeral_secret, &e_s)
            .ok_or(BudError::Handshake("invalid server ephemeral DH"))?;
        let (next_ck, mut k3) = kdf2(&self.ck, &shared);
        shared.zeroize();
        self.ck = next_ck;

        let plaintext = open(&k3, &self.h, sealed2)
            .ok_or(BudError::Handshake("message 2 authentication failed"))?;
        k3.zeroize();
        mix_hash(&mut self.h, sealed2);

        let secrets = derive_secrets(&self.ck, &self.h);
        Ok((plaintext, secrets))
    }
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct ServerKeys([u8; KEY_LEN]);

#[cfg(test)]
impl ServerKeys {
    pub(crate) fn from_secret_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn public_key(&self) -> ServerPublicKey {
        ServerPublicKey(x25519_public(&self.0))
    }
}

#[cfg(test)]
pub(crate) struct Message1<'a> {
    pub(crate) ts: u32,
    pub(crate) e_c: &'a [u8; KEY_LEN],
    pub(crate) hint: &'a [u8],
    pub(crate) sealed1: &'a [u8],
}

#[cfg(test)]
impl<'a> Message1<'a> {
    pub(crate) fn parse(buf: &'a [u8]) -> Result<Self, BudError> {
        let len = message1_len(buf)?.ok_or(BudError::Handshake("truncated message 1"))?;
        if buf.len() != len {
            return Err(BudError::Handshake("message 1 length mismatch"));
        }
        let ts = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let e_c: &[u8; KEY_LEN] = buf[4..36]
            .try_into()
            .map_err(|_| BudError::Handshake("bad client ephemeral"))?;
        let hint = &buf[36..62];
        let sealed1 = &buf[64..len];
        Ok(Self {
            ts,
            e_c,
            hint,
            sealed1,
        })
    }
}

#[cfg(test)]
pub(crate) struct ServerHandshake {
    pub(crate) flags: u16,
    pub(crate) payload: Vec<u8>,
    e_c: [u8; KEY_LEN],
    ck: [u8; HASH_LEN],
    h: [u8; HASH_LEN],
    early_secret: [u8; HASH_LEN],
}

#[cfg(test)]
impl ServerHandshake {
    pub(crate) fn read(
        server: &ServerKeys,
        msg: &Message1<'_>,
        stand_in: &[u8; KEY_LEN],
        lookup: impl FnOnce(&[u8; UID_LEN]) -> Option<UserKey>,
    ) -> Result<Self, BudError> {
        let (ck, h) = stealth_prologue(&server.public_key(), msg.ts);
        Self::read_with_state(server, msg, stand_in, ck, h, lookup)
    }

    pub(crate) fn read_h3(
        server: &ServerKeys,
        msg: &Message1<'_>,
        ekm: &[u8; HASH_LEN],
        path: &[u8],
        stand_in: &[u8; KEY_LEN],
        lookup: impl FnOnce(&[u8; UID_LEN]) -> Option<UserKey>,
    ) -> Result<Self, BudError> {
        let (ck, h) = h3_prologue(&server.public_key(), ekm, path);
        Self::read_with_state(server, msg, stand_in, ck, h, lookup)
    }

    fn read_with_state(
        server: &ServerKeys,
        msg: &Message1<'_>,
        stand_in: &[u8; KEY_LEN],
        mut ck: [u8; HASH_LEN],
        mut h: [u8; HASH_LEN],
        lookup: impl FnOnce(&[u8; UID_LEN]) -> Option<UserKey>,
    ) -> Result<Self, BudError> {
        mix_hash(&mut h, msg.e_c);
        ck = kdf1(&ck, &[msg.e_c]);
        let shared = dh(&server.0, msg.e_c).ok_or(BudError::Handshake("invalid client DH"))?;
        let (next_ck, k1) = kdf2(&ck, &shared);
        ck = next_ck;

        let hint = open(&k1, &h, msg.hint).ok_or(BudError::Handshake("hint rejected"))?;
        if hint.len() != UID_LEN + 2 {
            return Err(BudError::Handshake("invalid hint length"));
        }
        let uid: [u8; UID_LEN] = hint[..UID_LEN]
            .try_into()
            .map_err(|_| BudError::InvalidKey)?;
        let flags = u16::from_be_bytes([hint[UID_LEN], hint[UID_LEN + 1]]);
        mix_hash(&mut h, msg.hint);

        let user = lookup(&uid);
        let psk = user.as_ref().map_or(stand_in, UserKey::as_bytes);
        let (next_ck, t, k2) = kdf3(&ck, psk);
        ck = next_ck;
        mix_hash(&mut h, &t);

        let payload = open(&k2, &h, msg.sealed1);
        if user.is_none() || payload.is_none() {
            return Err(BudError::Handshake("client rejected"));
        }
        let payload = payload.ok_or(BudError::Handshake("client rejected"))?;
        mix_hash(&mut h, msg.sealed1);
        let early_secret = kdf1(&ck, &[&h, LABEL_ZERO_RTT]);

        Ok(Self {
            flags,
            payload,
            e_c: *msg.e_c,
            ck,
            h,
            early_secret,
        })
    }

    pub(crate) fn early_secret(&self) -> &[u8; HASH_LEN] {
        &self.early_secret
    }

    pub(crate) fn respond(
        mut self,
        payload: &[u8],
        ephemeral_secret: [u8; KEY_LEN],
    ) -> Result<(Vec<u8>, TrafficSecrets), BudError> {
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(BudError::Handshake("server payload too long"));
        }
        let e_s = x25519_public(&ephemeral_secret);
        mix_hash(&mut self.h, &e_s);
        self.ck = kdf1(&self.ck, &[&e_s]);
        let shared =
            dh(&ephemeral_secret, &self.e_c).ok_or(BudError::Handshake("invalid server DH"))?;
        let (next_ck, k3) = kdf2(&self.ck, &shared);
        self.ck = next_ck;
        let sealed2 = seal(&k3, &self.h, payload);
        mix_hash(&mut self.h, &sealed2);

        let mut msg2 = Vec::with_capacity(MSG2_FIXED_LEN + sealed2.len());
        msg2.extend_from_slice(&e_s);
        msg2.extend_from_slice(&(sealed2.len() as u16).to_be_bytes());
        msg2.extend_from_slice(&sealed2);

        let secrets = derive_secrets(&self.ck, &self.h);
        Ok((msg2, secrets))
    }
}
