use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use concord_common::sync::lock;

use super::crypto::{BudError, TAG_LEN};
use super::mask::{ClientOutcome, FIXED_BIT, LONG_HEADER_BIT, LongHeader, LongType};

pub(crate) const ARRIVAL_SHARDS: usize = 16;
pub(crate) const ARRIVAL_BUCKETS: usize = 16;
const ARRIVAL_WAYS: usize = 4;
const UNANSWERED_DATAGRAMS: u32 = 3;
pub(crate) const DEFAULT_SILENCE: Duration = Duration::from_secs(2);
pub(crate) const DEFAULT_HOP_INTERVAL_MIN: Duration = Duration::from_secs(24);
pub(crate) const DEFAULT_HOP_INTERVAL_MAX: Duration = Duration::from_secs(36);
pub(crate) const AVOID_TIME: Duration = Duration::from_secs(600);
pub(crate) const HOP_PROBE_INTERVAL: Duration = Duration::from_millis(250);
pub(crate) const HOP_PROBE_BURST: u64 = 2;
/// Silence after which a port is left while the client's first flight has had no answer
/// at all. Leaving costs nothing then (every port of the set is served, and the server
/// binds the connection to whichever port the flight reaches), and a dead or throttled
/// first port would otherwise cost the whole configured silence plus quinn's backed-off
/// retransmission timer. Once the server answered, the configured silence applies again:
/// a client that leaves the port of message 2 before the server has its finish deadlocks
/// the handshake (the server hears Handshake packets only where the flight came from).
pub(crate) const FIRST_FLIGHT_SILENCE: Duration = Duration::from_millis(600);

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PortSet {
    ranges: Vec<(u16, u16)>,
    first: u16,
    len: u32,
}

impl PortSet {
    pub(crate) fn from_port(port: u16) -> Self {
        Self {
            ranges: vec![(port, port)],
            first: port,
            len: 1,
        }
    }

    pub(crate) fn parse(spec: &str) -> Result<Self, BudError> {
        let mut raw = Vec::new();
        for part in spec.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((a, b)) = trimmed.split_once('-') {
                let lo: u16 = a
                    .trim()
                    .parse()
                    .map_err(|_| BudError::Config("invalid port range start"))?;
                let hi: u16 = b
                    .trim()
                    .parse()
                    .map_err(|_| BudError::Config("invalid port range end"))?;
                if lo == 0 || hi < lo {
                    return Err(BudError::Config("invalid port range bounds"));
                }
                raw.push((lo, hi));
            } else {
                let port: u16 = trimmed
                    .parse()
                    .map_err(|_| BudError::Config("invalid port number"))?;
                if port == 0 {
                    return Err(BudError::Config("port 0 is invalid"));
                }
                raw.push((port, port));
            }
        }
        if raw.is_empty() {
            return Err(BudError::Config("empty port set"));
        }
        raw.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(raw.len());
        for (lo, hi) in raw {
            if let Some(last) = merged.last_mut()
                && u32::from(lo) <= u32::from(last.1) + 1
            {
                last.1 = last.1.max(hi);
            } else {
                merged.push((lo, hi));
            }
        }
        let len: u32 = merged
            .iter()
            .map(|(lo, hi)| u32::from(*hi) - u32::from(*lo) + 1)
            .sum();
        let first = merged.first().map_or(0, |r| r.0);
        Ok(Self {
            ranges: merged,
            first,
            len,
        })
    }

    pub(crate) fn contains(&self, port: u16) -> bool {
        self.ranges
            .binary_search_by(|(lo, hi)| {
                if port < *lo {
                    std::cmp::Ordering::Greater
                } else if port > *hi {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    pub(crate) fn len(&self) -> u32 {
        self.len
    }

    pub(crate) fn nth(&self, index: u32) -> u16 {
        let mut idx = index % self.len.max(1);
        for &(lo, hi) in &self.ranges {
            let size = u32::from(hi) - u32::from(lo) + 1;
            if idx < size {
                return (u32::from(lo) + idx) as u16;
            }
            idx -= size;
        }
        self.first
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        self.ranges.iter().flat_map(|&(lo, hi)| lo..=hi)
    }
}

impl fmt::Debug for PortSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PortSet({:?})", self.ranges)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HopConfig {
    pub(crate) ports: PortSet,
    pub(crate) interval: Option<(Duration, Duration)>,
    pub(crate) silence: Option<Duration>,
    pub(crate) first_port: Option<u16>,
}

impl HopConfig {
    pub(crate) fn new(ports: PortSet) -> Self {
        Self {
            ports,
            interval: Some((DEFAULT_HOP_INTERVAL_MIN, DEFAULT_HOP_INTERVAL_MAX)),
            silence: Some(DEFAULT_SILENCE),
            first_port: None,
        }
    }
}

#[derive(Clone, Copy)]
struct Slot<V> {
    fingerprint: u64,
    stamp: u16,
    value: V,
}

#[derive(Clone, Copy)]
struct Bucket<V> {
    slots: [Slot<V>; ARRIVAL_WAYS],
    cursor: u8,
}

type ShardSlot<V> = Mutex<Box<[Bucket<V>]>>;

pub(crate) struct ArrivalTable<V> {
    hasher: RandomState,
    shards: Box<[ShardSlot<V>]>,
    shard_mask: usize,
    bucket_mask: usize,
    pending: AtomicUsize,
}

impl<V: Copy> ArrivalTable<V> {
    pub(crate) fn new(shards: usize, buckets: usize, blank: V) -> Self {
        let bucket = Bucket {
            slots: [Slot {
                fingerprint: 0,
                stamp: 0,
                value: blank,
            }; ARRIVAL_WAYS],
            cursor: 0,
        };
        Self {
            hasher: RandomState::new(),
            shards: (0..shards)
                .map(|_| Mutex::new(vec![bucket; buckets].into_boxed_slice()))
                .collect(),
            shard_mask: shards.saturating_sub(1),
            bucket_mask: buckets.saturating_sub(1),
            pending: AtomicUsize::new(0),
        }
    }

    fn place(&self, tag: &[u8; TAG_LEN]) -> (u64, usize, usize) {
        let hash = self.hasher.hash_one(tag);
        (
            hash | 1,
            (hash >> 48) as usize & self.shard_mask,
            (hash >> 32) as usize & self.bucket_mask,
        )
    }

    pub(crate) fn insert(&self, tag: &[u8; TAG_LEN], value: V, stamp: u16) {
        let (fingerprint, shard_idx, bucket_idx) = self.place(tag);
        let Some(shard_mutex) = self.shards.get(shard_idx) else {
            return;
        };
        let mut shard = lock(shard_mutex);
        let Some(bucket) = shard.get_mut(bucket_idx) else {
            return;
        };
        if bucket
            .slots
            .iter()
            .any(|slot| slot.fingerprint == fingerprint)
        {
            return;
        }
        let note = Slot {
            fingerprint,
            stamp,
            value,
        };
        if let Some(slot) = bucket.slots.iter_mut().find(|slot| slot.fingerprint == 0) {
            *slot = note;
            self.pending.fetch_add(1, Ordering::Relaxed);
        } else {
            let idx = usize::from(bucket.cursor) % ARRIVAL_WAYS;
            if let Some(slot) = bucket.slots.get_mut(idx) {
                *slot = note;
            }
            bucket.cursor = (bucket.cursor + 1) % (ARRIVAL_WAYS as u8);
        }
    }

    pub(crate) fn take(&self, tag: &[u8; TAG_LEN]) -> Option<V> {
        let (fingerprint, shard_idx, bucket_idx) = self.place(tag);
        let shard_mutex = self.shards.get(shard_idx)?;
        let mut shard = lock(shard_mutex);
        let bucket = shard.get_mut(bucket_idx)?;
        let slot = bucket
            .slots
            .iter_mut()
            .find(|slot| slot.fingerprint == fingerprint)?;
        slot.fingerprint = 0;
        self.pending.fetch_sub(1, Ordering::Relaxed);
        Some(slot.value)
    }

    pub(crate) fn expire(&self, now: u16, age: u16) -> usize {
        let mut gone = 0;
        for shard_mutex in &self.shards {
            let mut shard = lock(shard_mutex);
            let mut here = 0usize;
            for bucket in shard.iter_mut() {
                for slot in &mut bucket.slots {
                    if slot.fingerprint != 0 && now.wrapping_sub(slot.stamp) >= age {
                        slot.fingerprint = 0;
                        here += 1;
                    }
                }
            }
            if here > 0 {
                self.pending.fetch_sub(here, Ordering::Relaxed);
                gone += here;
            }
        }
        gone
    }
}

pub(crate) fn each_tag(datagram: &[u8], mut note: impl FnMut(&[u8; TAG_LEN])) {
    let mut rest = datagram;
    while let Some(&first) = rest.first() {
        if first & LONG_HEADER_BIT == 0 {
            if first & FIXED_BIT != 0
                && let Some(tag) = rest.last_chunk::<TAG_LEN>()
            {
                note(tag);
            }
            return;
        }
        let Some(header) = LongHeader::parse(rest) else {
            return;
        };
        if header.packet_len == 0 {
            return;
        }
        let Some(packet) = rest.get(..header.packet_len) else {
            return;
        };
        if header.ty == LongType::Handshake
            && packet.len() >= header.pn_offset + TAG_LEN
            && let Some(tag) = packet.last_chunk::<TAG_LEN>()
        {
            note(tag);
        }
        let Some(next) = rest.get(header.packet_len..) else {
            return;
        };
        rest = next;
    }
}

#[derive(Default)]
pub(crate) struct HopMemory {
    avoided: Mutex<HashMap<(IpAddr, u16), Instant>>,
    good: Mutex<HashMap<IpAddr, u16>>,
}

impl HopMemory {
    pub(crate) fn avoid(&self, ip: IpAddr, port: u16, until: Instant) {
        lock(&self.avoided).insert((ip.to_canonical(), port), until);
    }

    /// A port that answered the handshake of a connection: the next connection to the same
    /// address starts there instead of at a random port.
    pub(crate) fn note_good(&self, ip: IpAddr, port: u16) {
        lock(&self.good).insert(ip.to_canonical(), port);
    }

    pub(crate) fn good(&self, ip: IpAddr) -> Option<u16> {
        lock(&self.good).get(&ip.to_canonical()).copied()
    }

    pub(crate) fn forgive(&self, ip: IpAddr, port: u16) {
        lock(&self.avoided).remove(&(ip.to_canonical(), port));
    }

    pub(crate) fn avoided(&self, ip: IpAddr, now: Instant) -> Vec<u16> {
        let canonical = ip.to_canonical();
        let mut map = lock(&self.avoided);
        map.retain(|_, until| *until > now);
        map.iter()
            .filter_map(|(&(addr, port), _)| (addr == canonical).then_some(port))
            .collect()
    }
}

#[derive(Default)]
pub(crate) struct PathKick {
    budget: AtomicU64,
}

impl PathKick {
    pub(crate) fn grant(&self, packets: u64) {
        self.budget.store(packets, Ordering::Release);
    }

    pub(crate) fn consume(&self) -> bool {
        let mut cur = self.budget.load(Ordering::Acquire);
        loop {
            if cur == 0 {
                return false;
            }
            match self.budget.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    pub(crate) fn remaining(&self) -> u64 {
        self.budget.load(Ordering::Acquire)
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct HopStats {
    pub(crate) scheduled: u64,
    pub(crate) silence: u64,
    pub(crate) unacked: u64,
    pub(crate) probes: u64,
    pub(crate) current_port: u16,
}

pub(crate) struct HopShared {
    pub(crate) canonical: SocketAddr,
    pub(crate) ip: IpAddr,
    pub(crate) ports: PortSet,
    current: AtomicU16,
    answered: AtomicU32,
    pub(crate) arrivals: ArrivalTable<u16>,
    generation: AtomicU64,
    leave: AtomicU64,
    acked: AtomicU64,
    pub(crate) kick: Arc<PathKick>,
    scheduled: AtomicU64,
    silence: AtomicU64,
    unacked: AtomicU64,
    probes: AtomicU64,
}

impl HopShared {
    #[cfg(test)]
    pub(crate) fn current_port(&self) -> u16 {
        self.current.load(Ordering::Relaxed)
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    pub(crate) fn record_answer(&self, port: u16) {
        if self.ports.contains(port) {
            self.answered.store(u32::from(port) + 1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_ack(&self) {
        self.acked.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn acked_count(&self) -> u64 {
        self.acked.load(Ordering::Relaxed)
    }

    pub(crate) fn ask_leave(&self, generation: u64) {
        self.leave.store(generation + 1, Ordering::Relaxed);
    }

    pub(crate) fn grant_probe_budget(&self) {
        self.kick.grant(HOP_PROBE_BURST);
        self.probes.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> HopStats {
        HopStats {
            scheduled: self.scheduled.load(Ordering::Relaxed),
            silence: self.silence.load(Ordering::Relaxed),
            unacked: self.unacked.load(Ordering::Relaxed),
            probes: self.probes.load(Ordering::Relaxed),
            current_port: self.current.load(Ordering::Relaxed),
        }
    }
}

pub(crate) fn random_below(n: u32) -> u32 {
    if n <= 1 {
        return 0;
    }
    rand::random::<u32>() % n
}

pub(crate) struct Hop {
    shared: Arc<HopShared>,
    config: HopConfig,
    next_scheduled: Option<Instant>,
    unanswered: u32,
    third_at: Option<Instant>,
    pending_avoid: Vec<u16>,
    answered_before: bool,
    /// The server answered (an authenticated Handshake or 1-RTT packet arrived).
    heard: bool,
    /// Acknowledgements counted when message 2 was first seen; one more means the
    /// server has the client's finish, and the handshake no longer pins the port.
    finish_acks: Option<u64>,
    confirmed: bool,
    established: Arc<ClientOutcome>,
    memory: Arc<HopMemory>,
}

impl Hop {
    pub(crate) fn new(
        canonical: SocketAddr,
        config: HopConfig,
        established: Arc<ClientOutcome>,
        memory: Arc<HopMemory>,
        now: Instant,
        rng: &mut dyn FnMut(u32) -> u32,
    ) -> Self {
        let ip = canonical.ip().to_canonical();
        let first = config.first_port.unwrap_or_else(|| {
            let avoided = memory.avoided(ip, now);
            if let Some(good) = memory.good(ip)
                && config.ports.contains(good)
                && !avoided.contains(&good)
            {
                return good;
            }
            let canonical_port = canonical.port();
            if config.ports.contains(canonical_port) && !avoided.contains(&canonical_port) {
                return canonical_port;
            }
            let candidates: Vec<u16> = config
                .ports
                .iter()
                .filter(|port| !avoided.contains(port))
                .collect();
            candidates
                .get(rng(candidates.len() as u32) as usize)
                .copied()
                .unwrap_or_else(|| config.ports.nth(rng(config.ports.len())))
        });
        let shared = Arc::new(HopShared {
            canonical,
            ip,
            ports: config.ports.clone(),
            current: AtomicU16::new(first),
            answered: AtomicU32::new(0),
            arrivals: ArrivalTable::new(ARRIVAL_SHARDS, ARRIVAL_BUCKETS, 0),
            generation: AtomicU64::new(0),
            leave: AtomicU64::new(0),
            acked: AtomicU64::new(0),
            kick: Arc::default(),
            scheduled: AtomicU64::new(0),
            silence: AtomicU64::new(0),
            unacked: AtomicU64::new(0),
            probes: AtomicU64::new(0),
        });
        let mut hop = Self {
            shared,
            config,
            next_scheduled: None,
            unanswered: 0,
            third_at: None,
            pending_avoid: Vec::new(),
            answered_before: false,
            heard: false,
            finish_acks: None,
            confirmed: false,
            established,
            memory,
        };
        hop.next_scheduled = hop.draw_interval(rng).map(|time| now + time);
        hop
    }

    pub(crate) fn shared(&self) -> &Arc<HopShared> {
        &self.shared
    }

    fn draw_interval(&self, rng: &mut dyn FnMut(u32) -> u32) -> Option<Duration> {
        let (low, high) = self.config.interval?;
        let span = high
            .saturating_sub(low)
            .as_millis()
            .min(u128::from(u32::MAX - 1)) as u32;
        Some(low + Duration::from_millis(u64::from(rng(span + 1))))
    }

    fn current(&self) -> u16 {
        self.shared.current.load(Ordering::Relaxed)
    }

    pub(crate) fn destination(
        &mut self,
        now: Instant,
        rng: &mut dyn FnMut(u32) -> u32,
    ) -> SocketAddr {
        let ip = self.shared.ip;
        let peer_finished = self.established.peer_finished.load(Ordering::Acquire);
        if !self.confirmed && peer_finished {
            let acks = self.shared.acked_count();
            match self.finish_acks {
                None => self.finish_acks = Some(acks),
                Some(at) if acks > at => self.confirmed = true,
                Some(_) => {}
            }
        }
        let answered = self.shared.answered.swap(0, Ordering::Relaxed);
        if answered != 0 {
            self.heard = true;
        }
        if !self.confirmed
            && answered != 0
            && answered != u32::from(self.current()) + 1
            && let Ok(port) = u16::try_from(answered - 1)
            && self.shared.ports.contains(port)
        {
            // Until the handshake is confirmed the connection lives at the port the server
            // answers from (the one its copy of the flight reached first): follow it, or the
            // client's Handshake packets go where the server does not take them.
            self.shared.current.store(port, Ordering::Relaxed);
            self.unanswered = 0;
            self.third_at = None;
        }
        if answered == u32::from(self.current()) + 1 {
            self.unanswered = 0;
            self.third_at = None;
            if !self.answered_before {
                self.answered_before = true;
                let current = self.current();
                for port in self.pending_avoid.drain(..) {
                    if port != current {
                        self.memory.avoid(ip, port, now + AVOID_TIME);
                    }
                }
                self.memory.forgive(ip, current);
                self.memory.note_good(ip, current);
            }
        }
        let silence = self.config.silence.map(|configured| {
            if self.heard {
                configured
            } else {
                configured.min(FIRST_FLIGHT_SILENCE)
            }
        });
        let leave = self.shared.leave.swap(0, Ordering::Relaxed);
        if leave == self.shared.generation() + 1 {
            if self.change(now, true, rng) {
                self.shared.unacked.fetch_add(1, Ordering::Relaxed);
            }
        } else if silence.is_some_and(|silence| {
            self.third_at
                .is_some_and(|third| now.saturating_duration_since(third) >= silence)
        }) {
            if self.change(now, true, rng) {
                self.shared.silence.fetch_add(1, Ordering::Relaxed);
            }
        } else if self.next_scheduled.is_some_and(|time| now >= time)
            && self.established.peer_finished.load(Ordering::Acquire)
            && self.change(now, false, rng)
        {
            self.shared.scheduled.fetch_add(1, Ordering::Relaxed);
        }
        SocketAddr::new(self.shared.canonical.ip(), self.current())
    }

    /// Another port of the set for a copy of a datagram of the client's first flight
    /// (Initial and 0-RTT packets only) as long as the server has not answered: the copy
    /// makes the flight survive a dead port and a lost datagram at once. The server binds
    /// the connection to the port the first copy reached and takes the other for a
    /// retransmission; the client then follows the port the answer comes from.
    pub(crate) fn duplicate_destination(
        &self,
        datagram: &[u8],
        rng: &mut dyn FnMut(u32) -> u32,
    ) -> Option<SocketAddr> {
        if self.heard
            || self.established.peer_finished.load(Ordering::Acquire)
            || !first_flight_only(datagram)
        {
            return None;
        }
        let len = self.shared.ports.len();
        if len < 2 {
            return None;
        }
        let current = self.current();
        let canonical = self.shared.canonical.port();
        if canonical != current
            && self.shared.ports.contains(canonical)
            && !self.pending_avoid.contains(&canonical)
        {
            return Some(SocketAddr::new(self.shared.canonical.ip(), canonical));
        }
        let start = rng(len);
        (0..len)
            .map(|i| self.shared.ports.nth((start + i) % len))
            .find(|port| *port != current && !self.pending_avoid.contains(port))
            .or_else(|| {
                (0..len)
                    .map(|i| self.shared.ports.nth((start + i) % len))
                    .find(|port| *port != current)
            })
            .map(|port| SocketAddr::new(self.shared.canonical.ip(), port))
    }

    pub(crate) fn sent(&mut self, now: Instant, datagrams: u32) {
        let before = self.unanswered;
        self.unanswered = before.saturating_add(datagrams);
        let threshold = if self.heard { UNANSWERED_DATAGRAMS } else { 1 };
        if before < threshold && self.unanswered >= threshold {
            self.third_at = Some(now);
        }
    }

    fn change(&mut self, now: Instant, dead: bool, rng: &mut dyn FnMut(u32) -> u32) -> bool {
        let current = self.current();
        if dead && !self.pending_avoid.contains(&current) {
            self.pending_avoid.push(current);
        }
        let avoided = self.memory.avoided(self.shared.ip, now);
        let mut candidates: Vec<u16> = self
            .config
            .ports
            .iter()
            .filter(|port| {
                *port != current && !avoided.contains(port) && !self.pending_avoid.contains(port)
            })
            .collect();
        if candidates.is_empty() {
            // Every port was tried without an answer: clear the local shortlist so we
            // keep cycling without pinning all ports into shared avoidance on an outage.
            self.pending_avoid.clear();
            candidates = self
                .config
                .ports
                .iter()
                .filter(|port| *port != current)
                .collect();
        }
        self.unanswered = 0;
        self.third_at = None;
        self.next_scheduled = self.draw_interval(rng).map(|time| now + time);
        if candidates.is_empty() {
            return false;
        }
        self.answered_before = false;
        let preferred = if dead {
            self.memory
                .good(self.shared.ip)
                .filter(|port| candidates.contains(port))
                .or_else(|| {
                    let canonical = self.shared.canonical.port();
                    candidates.contains(&canonical).then_some(canonical)
                })
        } else {
            None
        };
        let next = if let Some(port) = preferred {
            port
        } else if let Some(&port) = candidates.get(rng(candidates.len() as u32) as usize) {
            port
        } else {
            return false;
        };
        self.shared.current.store(next, Ordering::Relaxed);
        self.shared.generation.fetch_add(1, Ordering::Relaxed);
        true
    }
}

/// Whether every packet of a (not yet masked) datagram is an Initial or 0-RTT packet.
fn first_flight_only(datagram: &[u8]) -> bool {
    let mut rest = datagram;
    let mut any = false;
    while !rest.is_empty() {
        let Some(header) = LongHeader::parse(rest) else {
            return false;
        };
        if !matches!(header.ty, LongType::Initial | LongType::ZeroRtt) || header.packet_len == 0 {
            return false;
        }
        any = true;
        let Some(next) = rest.get(header.packet_len..) else {
            return false;
        };
        rest = next;
    }
    any
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn test_hop(
        ports: &str,
        canonical_port: u16,
        mem: Arc<HopMemory>,
        now: Instant,
        rng: &mut dyn FnMut(u32) -> u32,
    ) -> Hop {
        let canonical = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), canonical_port);
        let cfg = HopConfig::new(PortSet::parse(ports).unwrap());
        let outcome = Arc::new(ClientOutcome::default());
        Hop::new(canonical, cfg, outcome, mem, now, rng)
    }

    #[test]
    fn cold_start_prefers_canonical_port() {
        let mem = Arc::new(HopMemory::default());
        let now = Instant::now();
        // Even when rng picks the last candidate, cold start chooses canonical 443.
        let hop = test_hop("443,20000-20015", 443, mem, now, &mut |n| {
            n.saturating_sub(1)
        });
        assert_eq!(hop.shared().current_port(), 443);
    }

    #[test]
    fn handshake_leaves_dead_port_after_first_datagram_silence() {
        let mem = Arc::new(HopMemory::default());
        let start = Instant::now();
        let mut hop = test_hop("443,20000-20002", 443, mem, start, &mut |_| 0);
        assert_eq!(hop.shared().current_port(), 443);

        // Single unanswered Initial datagram starts the 600 ms handshake silence timer.
        hop.sent(start, 1);
        assert_eq!(
            hop.destination(start + Duration::from_millis(300), &mut |_| 0)
                .port(),
            443
        );
        let next = hop
            .destination(start + FIRST_FLIGHT_SILENCE, &mut |_| 0)
            .port();
        assert_ne!(next, 443);
    }

    #[test]
    fn multiple_dead_ports_are_all_remembered_and_avoided() {
        let mem = Arc::new(HopMemory::default());
        let start = Instant::now();
        let mut hop = test_hop("443,20000-20002", 20000, mem.clone(), start, &mut |_| 0);
        assert_eq!(hop.shared().current_port(), 20000);

        // Fail 20000 and 443 in sequence before 20001 finally answers.
        hop.sent(start, 1);
        let p2 = hop
            .destination(start + FIRST_FLIGHT_SILENCE, &mut |_| 0)
            .port();
        assert_ne!(p2, 20000);

        hop.sent(start + FIRST_FLIGHT_SILENCE, 1);
        let p3 = hop
            .destination(start + FIRST_FLIGHT_SILENCE * 2, &mut |_| 0)
            .port();
        assert_ne!(p3, 20000);
        assert_ne!(p3, p2);

        hop.shared().record_answer(p3);
        let _ = hop.destination(start + FIRST_FLIGHT_SILENCE * 2, &mut |_| 0);
        let avoided = mem.avoided(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            start + Duration::from_secs(2),
        );
        assert!(avoided.contains(&20000), "avoided={avoided:?}");
        assert!(avoided.contains(&p2), "avoided={avoided:?}");
        assert!(!avoided.contains(&p3), "avoided={avoided:?}");
        assert_eq!(mem.good(IpAddr::V4(Ipv4Addr::LOCALHOST)), Some(p3));
    }

    #[test]
    fn dead_port_recovery_falls_back_to_good_port() {
        let mem = Arc::new(HopMemory::default());
        let start = Instant::now();
        let canonical = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let mut cfg = HopConfig::new(PortSet::parse("443,20000-20005").unwrap());
        cfg.interval = Some((Duration::from_secs(10), Duration::from_secs(10)));
        let outcome = Arc::new(ClientOutcome::default());
        outcome.peer_finished.store(true, Ordering::Release);
        let mut hop = Hop::new(canonical, cfg, outcome, mem.clone(), start, &mut |_| 0);

        // Establish 443 as known-good.
        hop.shared().record_answer(443);
        assert_eq!(hop.destination(start, &mut |_| 0).port(), 443);
        assert_eq!(mem.good(IpAddr::V4(Ipv4Addr::LOCALHOST)), Some(443));

        // Scheduled hop moves to a hop port; when that port is dead, recovery jumps
        // straight back to 443 instead of gambling on another unverified port.
        let hopped = hop
            .destination(start + Duration::from_secs(11), &mut |_| 0)
            .port();
        assert_ne!(hopped, 443);
        let generation = hop.shared().generation();
        hop.shared().ask_leave(generation);
        let recovered = hop
            .destination(start + Duration::from_secs(12), &mut |n| {
                n.saturating_sub(1)
            })
            .port();
        assert_eq!(recovered, 443);
    }
}
