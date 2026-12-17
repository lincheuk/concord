use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit as _};
use aes_gcm::Aes128Gcm;
use bytes::BytesMut;
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::AeadInOut;
use quinn::crypto::{CryptoError, HeaderKey, KeyPair, Keys, PacketKey};
use quinn_proto::{ConnectionId, Side};
use zeroize::Zeroize;

use super::crypto::{Deployment, HASH_LEN, TAG_LEN, kdf1};
use super::hop::HopShared;

pub(crate) const HP_SAMPLE_LEN: usize = 16;
const PAD_BASE_WIDE: usize = 27;
const PAD_BASE_CID8: usize = 19;
const PAD_JITTER_MASK: usize = 15;

const AES_CONFIDENTIALITY_LIMIT: u64 = 1 << 23;
const AES_INTEGRITY_LIMIT: u64 = 1 << 52;
const CHACHA_CONFIDENTIALITY_LIMIT: u64 = 1 << 62;
const CHACHA_INTEGRITY_LIMIT: u64 = 1 << 36;

const LABEL_BUD_KEY: &[u8] = b"bud key";
const LABEL_BUD_IV: &[u8] = b"bud iv";
const LABEL_BUD_HP: &[u8] = b"bud hp";
const LABEL_BUD_KU: &[u8] = b"bud ku";
const LABEL_BUD_INIT_C: &[u8] = b"bud init c";
const LABEL_BUD_INIT_S: &[u8] = b"bud init s";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum BudCipher {
    #[cfg_attr(any(target_arch = "x86_64", target_arch = "aarch64"), default)]
    Aes128Gcm,
    #[cfg_attr(not(any(target_arch = "x86_64", target_arch = "aarch64")), default)]
    ChaCha20Poly1305,
}

impl BudCipher {
    pub(crate) fn preferred() -> Self {
        Self::default()
    }

    pub(crate) fn id(self) -> u16 {
        match self {
            Self::Aes128Gcm => 0,
            Self::ChaCha20Poly1305 => 1,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_id(id: u16) -> Option<Self> {
        match id {
            0 => Some(Self::Aes128Gcm),
            1 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    pub(crate) fn parse(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Self::preferred(),
            "aes" | "aes-128-gcm" => Self::Aes128Gcm,
            _ => Self::ChaCha20Poly1305,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "kept for Initial and test paths")
    )]
    Long,
    Short,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Padding {
    None,
    Wide,
    Cid8,
}

enum PacketAead {
    Aes(Box<Aes128Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

#[derive(Clone)]
pub(crate) struct HopHook {
    shared: Arc<HopShared>,
    handshake_seen: Option<Arc<AtomicBool>>,
    highest_pn: Arc<AtomicU64>,
}

impl HopHook {
    pub(crate) fn new(shared: Arc<HopShared>, handshake_seen: Option<Arc<AtomicBool>>) -> Self {
        Self {
            shared,
            handshake_seen,
            highest_pn: Arc::new(AtomicU64::new(0)),
        }
    }

    fn note_opened(&self, pn: u64, tag: &[u8; TAG_LEN]) {
        if let Some(flag) = &self.handshake_seen {
            flag.store(true, Ordering::Release);
        }
        let mut prev = self.highest_pn.load(Ordering::Relaxed);
        loop {
            if pn < prev {
                return;
            }
            match self.highest_pn.compare_exchange_weak(
                prev,
                pn.saturating_add(1),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
        if let Some(port) = self.shared.arrivals.take(tag) {
            self.shared.record_answer(port);
        }
    }
}

pub(crate) struct BudPacketKey {
    cipher: BudCipher,
    aead: PacketAead,
    iv: [u8; 12],
    handshake_seen: Option<Arc<AtomicBool>>,
    hop_hook: Option<HopHook>,
    previous: Option<Box<BudPacketKey>>,
    retired: Arc<AtomicBool>,
}

impl Drop for BudPacketKey {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl BudPacketKey {
    pub(crate) fn new(cipher: BudCipher, secret: &[u8; HASH_LEN]) -> Self {
        let mut key_full = kdf1(secret, &[LABEL_BUD_KEY]);
        let iv_full = kdf1(secret, &[LABEL_BUD_IV]);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_full[..12]);
        let aead = match cipher {
            BudCipher::Aes128Gcm => {
                let mut key = [0u8; 16];
                key.copy_from_slice(&key_full[..16]);
                let instance = Aes128Gcm::new((&key).into());
                key.zeroize();
                PacketAead::Aes(Box::new(instance))
            }
            BudCipher::ChaCha20Poly1305 => {
                PacketAead::ChaCha(Box::new(ChaCha20Poly1305::new((&key_full).into())))
            }
        };
        key_full.zeroize();
        Self {
            cipher,
            aead,
            iv,
            handshake_seen: None,
            hop_hook: None,
            previous: None,
            retired: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(crate) fn with_handshake_seen(mut self, seen: Arc<AtomicBool>) -> Self {
        self.handshake_seen = Some(seen);
        self
    }

    pub(crate) fn with_hop_hook(mut self, hook: HopHook) -> Self {
        self.hop_hook = Some(hook);
        self
    }

    pub(crate) fn with_previous(mut self, previous: Self) -> Self {
        self.previous = Some(Box::new(previous));
        self
    }

    fn nonce(&self, packet: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        let pn = packet.to_be_bytes();
        for (n, &p) in nonce[4..].iter_mut().zip(pn.iter()) {
            *n ^= p;
        }
        nonce
    }

    pub(crate) fn seal(&self, packet: u64, ad: &[u8], data: &mut [u8]) -> [u8; TAG_LEN] {
        let nonce = self.nonce(packet);
        let tag = match &self.aead {
            PacketAead::Aes(aes) => aes
                .encrypt_inout_detached((&nonce).into(), ad, data.into())
                .unwrap_or_else(|_| [0u8; TAG_LEN].into()),
            PacketAead::ChaCha(chacha) => chacha
                .encrypt_inout_detached((&nonce).into(), ad, data.into())
                .unwrap_or_else(|_| [0u8; TAG_LEN].into()),
        };
        tag.into()
    }

    pub(crate) fn open(
        &self,
        packet: u64,
        ad: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let plain_len = buf.len().checked_sub(TAG_LEN).ok_or(CryptoError)?;
        let (cipher_slice, tag_slice) = buf.split_at_mut_checked(plain_len).ok_or(CryptoError)?;
        let tag: [u8; TAG_LEN] = (&*tag_slice).try_into().map_err(|_| CryptoError)?;
        let nonce = self.nonce(packet);
        let res = match &self.aead {
            PacketAead::Aes(aes) => {
                aes.decrypt_inout_detached((&nonce).into(), ad, cipher_slice.into(), (&tag).into())
            }
            PacketAead::ChaCha(chacha) => chacha.decrypt_inout_detached(
                (&nonce).into(),
                ad,
                cipher_slice.into(),
                (&tag).into(),
            ),
        };
        if res.is_err() {
            return Err(CryptoError);
        }
        Ok(plain_len)
    }

    fn try_open_with_hop(&self, packet: u64, header: &[u8], payload: &mut BytesMut) -> bool {
        let Some(tag) = payload.last_chunk::<TAG_LEN>().copied() else {
            return false;
        };
        let mut copy = payload.to_vec();
        if self.open(packet, header, &mut copy).is_ok() {
            if let Some(hook) = &self.hop_hook {
                hook.note_opened(packet, &tag);
            }
            return true;
        }
        false
    }
}

impl PacketKey for BudPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let Some(body_len) = buf.len().checked_sub(header_len + TAG_LEN) else {
            return;
        };
        let Some((header, rest)) = buf.split_at_mut_checked(header_len) else {
            return;
        };
        let Some((payload, tag_out)) = rest.split_at_mut_checked(body_len) else {
            return;
        };
        let tag = self.seal(packet, header, payload);
        if tag_out.len() == TAG_LEN {
            tag_out.copy_from_slice(&tag);
        }
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let tag_copy = payload.last_chunk::<TAG_LEN>().copied();
        match self.open(packet, header, payload.as_mut()) {
            Ok(plain_len) => {
                payload.truncate(plain_len);
                if let Some(seen) = &self.handshake_seen {
                    seen.store(true, Ordering::Release);
                }
                if let Some(hook) = &self.hop_hook {
                    if let Some(tag) = tag_copy {
                        hook.note_opened(packet, &tag);
                    }
                    if let Some(prev) = &self.previous {
                        prev.retired.store(true, Ordering::Release);
                    }
                }
                Ok(())
            }
            Err(err) => {
                if let Some(prev) = &self.previous
                    && !prev.retired.load(Ordering::Acquire)
                {
                    let _ = prev.try_open_with_hop(packet, header, payload);
                }
                Err(err)
            }
        }
    }

    fn confidentiality_limit(&self) -> u64 {
        match self.cipher {
            BudCipher::Aes128Gcm => AES_CONFIDENTIALITY_LIMIT,
            BudCipher::ChaCha20Poly1305 => CHACHA_CONFIDENTIALITY_LIMIT,
        }
    }

    fn integrity_limit(&self) -> u64 {
        match self.cipher {
            BudCipher::Aes128Gcm => AES_INTEGRITY_LIMIT,
            BudCipher::ChaCha20Poly1305 => CHACHA_INTEGRITY_LIMIT,
        }
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }
}

enum HeaderCipher {
    Aes(Box<Aes128>),
    ChaCha([u8; 32]),
}

impl Drop for HeaderCipher {
    fn drop(&mut self) {
        if let Self::ChaCha(key) = self {
            key.zeroize();
        }
    }
}

pub(crate) struct BudHeaderKey {
    cipher: HeaderCipher,
    pad_base: usize,
    pad_current: AtomicUsize,
}

impl BudHeaderKey {
    pub(crate) fn new(cipher: BudCipher, secret: &[u8; HASH_LEN], padding: Padding) -> Self {
        let mut hp = kdf1(secret, &[LABEL_BUD_HP]);
        let hc = match cipher {
            BudCipher::Aes128Gcm => {
                let mut key = [0u8; 16];
                key.copy_from_slice(&hp[..16]);
                let aes = Aes128::new((&key).into());
                key.zeroize();
                HeaderCipher::Aes(Box::new(aes))
            }
            BudCipher::ChaCha20Poly1305 => HeaderCipher::ChaCha(hp),
        };
        hp.zeroize();
        let pad_base = match padding {
            Padding::None => HP_SAMPLE_LEN,
            Padding::Wide => PAD_BASE_WIDE,
            Padding::Cid8 => PAD_BASE_CID8,
        };
        Self {
            cipher: hc,
            pad_base,
            pad_current: AtomicUsize::new(pad_base),
        }
    }

    pub(crate) fn mask(&self, sample: &[u8; HP_SAMPLE_LEN]) -> [u8; HP_SAMPLE_LEN] {
        match &self.cipher {
            HeaderCipher::Aes(aes) => {
                let mut block = aes::cipher::Block::<Aes128>::from(*sample);
                aes.encrypt_block(&mut block);
                block.into()
            }
            HeaderCipher::ChaCha(key) => chacha20_hp_mask(key, sample),
        }
    }

    fn apply(&self, pn_offset: usize, packet: &mut [u8], encrypt: bool) {
        let sample_start = pn_offset + 4;
        let Some(sample_slice) = packet.get(sample_start..sample_start + HP_SAMPLE_LEN) else {
            return;
        };
        let Ok(sample): Result<[u8; HP_SAMPLE_LEN], _> = sample_slice.try_into() else {
            return;
        };
        let mask = self.mask(&sample);
        let Some(&first_before) = packet.first() else {
            return;
        };
        let bits = if first_before & 0x80 != 0 { 0x0f } else { 0x1f };
        let pn_len = if encrypt {
            usize::from(first_before & 0x03) + 1
        } else {
            usize::from((first_before ^ (mask[0] & bits)) & 0x03) + 1
        };
        if let Some(first) = packet.first_mut() {
            *first ^= mask[0] & bits;
        }
        if let Some(pn_bytes) = packet.get_mut(pn_offset..pn_offset + pn_len) {
            for (dst, &m) in pn_bytes.iter_mut().zip(mask[1..].iter()) {
                *dst ^= m;
            }
        }
        if encrypt && self.pad_base > HP_SAMPLE_LEN {
            let jitter = usize::from(mask[HP_SAMPLE_LEN - 1]) & PAD_JITTER_MASK;
            self.pad_current
                .store(self.pad_base + jitter, Ordering::Relaxed);
        }
    }
}

impl HeaderKey for BudHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, false);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, true);
    }

    fn sample_size(&self) -> usize {
        self.pad_current.load(Ordering::Relaxed)
    }
}

fn chacha20_hp_mask(key: &[u8; 32], sample: &[u8; HP_SAMPLE_LEN]) -> [u8; HP_SAMPLE_LEN] {
    fn quarter(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        let Ok([sa, sb, sc, sd]) = state.get_disjoint_mut([a, b, c, d]) else {
            return;
        };
        *sa = sa.wrapping_add(*sb);
        *sd = (*sd ^ *sa).rotate_left(16);
        *sc = sc.wrapping_add(*sd);
        *sb = (*sb ^ *sc).rotate_left(12);
        *sa = sa.wrapping_add(*sb);
        *sd = (*sd ^ *sa).rotate_left(8);
        *sc = sc.wrapping_add(*sd);
        *sb = (*sb ^ *sc).rotate_left(7);
    }
    let word = |b0: u8, b1: u8, b2: u8, b3: u8| u32::from_le_bytes([b0, b1, b2, b3]);
    let mut initial = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        word(key[0], key[1], key[2], key[3]),
        word(key[4], key[5], key[6], key[7]),
        word(key[8], key[9], key[10], key[11]),
        word(key[12], key[13], key[14], key[15]),
        word(key[16], key[17], key[18], key[19]),
        word(key[20], key[21], key[22], key[23]),
        word(key[24], key[25], key[26], key[27]),
        word(key[28], key[29], key[30], key[31]),
        word(sample[0], sample[1], sample[2], sample[3]),
        word(sample[4], sample[5], sample[6], sample[7]),
        word(sample[8], sample[9], sample[10], sample[11]),
        word(sample[12], sample[13], sample[14], sample[15]),
    ];
    let mut state = initial;
    for _ in 0..10 {
        quarter(&mut state, 0, 4, 8, 12);
        quarter(&mut state, 1, 5, 9, 13);
        quarter(&mut state, 2, 6, 10, 14);
        quarter(&mut state, 3, 7, 11, 15);
        quarter(&mut state, 0, 5, 10, 15);
        quarter(&mut state, 1, 6, 11, 12);
        quarter(&mut state, 2, 7, 8, 13);
        quarter(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; HP_SAMPLE_LEN];
    for ((dst, cur), init) in out
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(state.iter())
        .zip(initial.iter())
    {
        dst.copy_from_slice(&cur.wrapping_add(*init).to_le_bytes());
    }
    initial.zeroize();
    state.zeroize();
    out
}

pub(crate) fn next_secret(secret: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    kdf1(secret, &[LABEL_BUD_KU])
}

pub(crate) fn packet_keys(
    cipher: BudCipher,
    side: Side,
    client_secret: &[u8; HASH_LEN],
    server_secret: &[u8; HASH_LEN],
) -> KeyPair<Box<dyn PacketKey>> {
    let (local_s, remote_s) = match side {
        Side::Client => (client_secret, server_secret),
        Side::Server => (server_secret, client_secret),
    };
    KeyPair {
        local: Box::new(BudPacketKey::new(cipher, local_s)),
        remote: Box::new(BudPacketKey::new(cipher, remote_s)),
    }
}

pub(crate) fn keys(
    cipher: BudCipher,
    side: Side,
    level: Level,
    client_secret: &[u8; HASH_LEN],
    server_secret: &[u8; HASH_LEN],
) -> Keys {
    let (local_s, remote_s) = match side {
        Side::Client => (client_secret, server_secret),
        Side::Server => (server_secret, client_secret),
    };
    let send_pad = match (side, level) {
        (Side::Client, Level::Short) => Padding::Cid8,
        _ => Padding::Wide,
    };
    Keys {
        header: KeyPair {
            local: Box::new(BudHeaderKey::new(cipher, local_s, send_pad)),
            remote: Box::new(BudHeaderKey::new(cipher, remote_s, Padding::None)),
        },
        packet: KeyPair {
            local: Box::new(BudPacketKey::new(cipher, local_s)),
            remote: Box::new(BudPacketKey::new(cipher, remote_s)),
        },
    }
}

pub(crate) fn initial_keys(deployment: &Deployment, dst_cid: &ConnectionId, side: Side) -> Keys {
    let secret = deployment.initial_secret(dst_cid);
    let client_s = kdf1(&secret, &[LABEL_BUD_INIT_C]);
    let server_s = kdf1(&secret, &[LABEL_BUD_INIT_S]);
    keys(
        BudCipher::Aes128Gcm,
        side,
        Level::Long,
        &client_s,
        &server_s,
    )
}

pub(crate) fn early_keys(
    cipher: BudCipher,
    side: Side,
    secret: &[u8; HASH_LEN],
) -> (Box<dyn HeaderKey>, Box<dyn PacketKey>) {
    let pad = if side.is_client() {
        Padding::Wide
    } else {
        Padding::None
    };
    (
        Box::new(BudHeaderKey::new(cipher, secret, pad)),
        Box::new(BudPacketKey::new(cipher, secret)),
    )
}
