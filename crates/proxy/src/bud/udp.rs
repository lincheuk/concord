use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use concord_common::Address;

use super::mask::{get_varint, put_varint, varint};
use super::wire::{
    FORM_CONTROL, MIN_INITIAL_DATAGRAM, QUIC_BLOCK_PORT, classify_quic_initial,
    decode_socks5_address, encode_socks5_address, is_long_header,
};

pub(crate) const FORM_COMPACT: u64 = 0;
pub(crate) const FORM_FULL: u64 = 1;
pub(crate) const FORM_FRAGMENT: u64 = 2;

pub(crate) const OP_FLOW_ACK: u8 = 1;
pub(crate) const OP_FLOW_RESET: u8 = 2;

pub(crate) const MAX_UDP_PAYLOAD: usize = 65_535;
const MIN_REUSE_IDLE: Duration = Duration::from_secs(5);
const REACK_INTERVAL: Duration = Duration::from_millis(20);
const RESET_BURST: u32 = 16;
const RESET_REFILL_INTERVAL: Duration = Duration::from_millis(50);
const RESET_REPEAT: Duration = Duration::from_millis(100);
const RESET_MEMORY: usize = RESET_BURST as usize + 2;
const REASSEMBLY_TTL: Duration = Duration::from_secs(5);
const REASSEMBLY_SLOTS: usize = 64;
const REASSEMBLY_BYTES: usize = 4 << 20;

const TARGET_BUDGET_DELAY_SECS: f64 = 0.075;
const MIN_BUDGET_DATAGRAMS: usize = 32;

pub(crate) struct DatagramBudget {
    empty_space: usize,
    frame_limit: usize,
}

impl DatagramBudget {
    pub(crate) fn measure(conn: &quinn::Connection) -> Self {
        let empty_space = conn.datagram_send_buffer_space();
        let frame_limit = conn.max_datagram_size().unwrap_or(1200).max(1200);
        Self {
            empty_space,
            frame_limit,
        }
    }

    pub(crate) fn admits(&self, conn: &quinn::Connection, payload_len: usize) -> bool {
        let waiting = self
            .empty_space
            .saturating_sub(conn.datagram_send_buffer_space());
        if waiting == 0 {
            return true;
        }
        let min_limit = MIN_BUDGET_DATAGRAMS.saturating_mul(self.frame_limit);
        let rtt = conn.rtt().as_secs_f64();
        let rate_limit = if rtt > 0.0 {
            let cwnd = conn.stats().path.cwnd as f64;
            (cwnd / rtt * TARGET_BUDGET_DELAY_SECS) as usize
        } else {
            min_limit
        };
        let limit = min_limit.max(rate_limit);
        waiting.saturating_add(payload_len) <= limit
    }
}

#[derive(Default)]
pub(crate) struct UdpCounters {
    pub(crate) tx_compact: AtomicU64,
    pub(crate) tx_full: AtomicU64,
    pub(crate) rx_compact: AtomicU64,
    pub(crate) rx_full: AtomicU64,
    pub(crate) dropped_blocked: AtomicU64,
    pub(crate) dropped_congested: AtomicU64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct FlowKey {
    pub(crate) session: u64,
    pub(crate) dest: Address,
}

struct QuicFlow {
    up: u16,
    #[cfg(test)]
    down: Option<u16>,
}

struct TxFlow {
    id: u64,
    acked: bool,
    last_used: Instant,
    uplink_seen: bool,
    quic: Option<QuicFlow>,
    blocked: bool,
}

struct RxFlow {
    session: u64,
    dest: Address,
    last_ack: Instant,
}

struct PartialPacket {
    count: u8,
    received: u16,
    bytes: usize,
    created: Instant,
    pieces: Vec<Option<Bytes>>,
}

#[derive(Default)]
struct Reassembler {
    entries: HashMap<(u64, u16), PartialPacket>,
    total_bytes: usize,
}

impl Reassembler {
    fn drop_entry(&mut self, key: &(u64, u16)) {
        if let Some(old) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.bytes);
        }
    }

    fn expire(&mut self, now: Instant) {
        let stale: Vec<(u64, u16)> = self
            .entries
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.created) >= REASSEMBLY_TTL)
            .map(|(k, _)| *k)
            .collect();
        for key in stale {
            self.drop_entry(&key);
        }
    }

    fn add(
        &mut self,
        key: (u64, u16),
        index: u8,
        count: u8,
        piece: Bytes,
        now: Instant,
    ) -> Option<Bytes> {
        if count < 2 || index >= count || piece.is_empty() {
            return None;
        }
        let reset = self.entries.get(&key).is_some_and(|p| {
            p.count != count
                || now.saturating_duration_since(p.created) >= REASSEMBLY_TTL
                || p.pieces
                    .get(usize::from(index))
                    .and_then(|s| s.as_ref())
                    .is_some_and(|old| old.as_ref() != piece.as_ref())
        });
        if reset {
            self.drop_entry(&key);
        }
        if !self.entries.contains_key(&key) {
            self.expire(now);
            while self.entries.len() >= REASSEMBLY_SLOTS
                || self.total_bytes.saturating_add(piece.len()) > REASSEMBLY_BYTES
            {
                let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, p)| p.created)
                    .map(|(k, _)| *k)
                else {
                    break;
                };
                self.drop_entry(&oldest);
            }
            if self.total_bytes.saturating_add(piece.len()) > REASSEMBLY_BYTES {
                return None;
            }
            self.entries.insert(
                key,
                PartialPacket {
                    count,
                    received: 0,
                    bytes: 0,
                    created: now,
                    pieces: vec![None; usize::from(count)],
                },
            );
        }
        let entry = self.entries.get_mut(&key)?;
        let slot = entry.pieces.get_mut(usize::from(index))?;
        if slot.is_some() {
            return None;
        }
        let piece_len = piece.len();
        *slot = Some(piece);
        entry.received += 1;
        entry.bytes += piece_len;
        self.total_bytes += piece_len;
        if usize::from(entry.received) < usize::from(entry.count) {
            return None;
        }
        let finished = self.entries.remove(&key)?;
        self.total_bytes = self.total_bytes.saturating_sub(finished.bytes);
        if finished.bytes > MAX_UDP_PAYLOAD + 512 {
            return None;
        }
        let mut out = BytesMut::with_capacity(finished.bytes);
        for part in finished.pieces.into_iter().flatten() {
            out.put_slice(&part);
        }
        Some(out.freeze())
    }
}

pub(crate) struct Received {
    pub(crate) session: u64,
    pub(crate) dest: Address,
    pub(crate) payload: Bytes,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Up,
    #[cfg(test)]
    Down,
}

pub(crate) struct Mux {
    counters: Arc<UdpCounters>,
    tx: HashMap<FlowKey, TxFlow>,
    tx_ids: HashMap<u64, FlowKey>,
    free_ids: BinaryHeap<Reverse<u64>>,
    quarantine: BinaryHeap<Reverse<(Instant, u64)>>,
    next_id: u64,
    peer_table: u64,
    tx_capacity: usize,
    next_packet_id: u16,
    last_pressure_sweep: Option<Instant>,
    rx: HashMap<u64, RxFlow>,
    local_table: u64,
    reassembler: Reassembler,
    reset_tokens: u32,
    reset_refilled: Option<Instant>,
    recent_resets: [Option<(u64, Instant)>; RESET_MEMORY],
    next_reset: usize,
}

impl Mux {
    pub(crate) fn new(local_table: u32, peer_table: u32, counters: Arc<UdpCounters>) -> Self {
        Self {
            counters,
            tx: HashMap::new(),
            tx_ids: HashMap::new(),
            free_ids: BinaryHeap::new(),
            quarantine: BinaryHeap::new(),
            next_id: 1,
            peer_table: u64::from(peer_table),
            tx_capacity: Self::tx_capacity(peer_table),
            next_packet_id: 0,
            last_pressure_sweep: None,
            rx: HashMap::new(),
            local_table: u64::from(local_table),
            reassembler: Reassembler::default(),
            reset_tokens: RESET_BURST,
            reset_refilled: None,
            recent_resets: [None; RESET_MEMORY],
            next_reset: 0,
        }
    }

    fn tx_capacity(peer_table: u32) -> usize {
        (peer_table as usize).saturating_mul(4).max(4096)
    }

    pub(crate) fn set_peer_table(&mut self, peer_table: u32) {
        self.peer_table = u64::from(peer_table);
        self.tx_capacity = Self::tx_capacity(peer_table);
        let over: Vec<u64> = self
            .tx_ids
            .keys()
            .copied()
            .filter(|id| *id > self.peer_table)
            .collect();
        for id in over {
            if let Some(key) = self.tx_ids.remove(&id)
                && let Some(flow) = self.tx.get_mut(&key)
            {
                flow.id = 0;
                flow.acked = false;
            }
        }
        self.free_ids.retain(|Reverse(id)| *id <= self.peer_table);
        self.quarantine
            .retain(|Reverse((_, id))| *id <= self.peer_table);
        self.next_id = self.next_id.min(self.peer_table + 1);
    }

    fn allocate_id(&mut self, now: Instant) -> u64 {
        while let Some(Reverse((ready, id))) = self.quarantine.peek().copied()
            && ready <= now
        {
            self.quarantine.pop();
            self.free_ids.push(Reverse(id));
        }
        if let Some(Reverse(id)) = self.free_ids.pop() {
            return id;
        }
        if self.next_id <= self.peer_table {
            self.next_id += 1;
            return self.next_id - 1;
        }
        0
    }

    fn remove_flow(&mut self, key: &FlowKey) {
        if let Some(flow) = self.tx.remove(key)
            && flow.id != 0
        {
            self.tx_ids.remove(&flow.id);
            self.quarantine
                .push(Reverse((flow.last_used + MIN_REUSE_IDLE, flow.id)));
        }
    }

    pub(crate) fn sweep(&mut self, now: Instant, idle: Duration) {
        let idle = idle.max(MIN_REUSE_IDLE);
        let stale: Vec<FlowKey> = self
            .tx
            .iter()
            .filter(|(_, f)| now.saturating_duration_since(f.last_used) >= idle)
            .map(|(k, _)| k.clone())
            .collect();
        for key in stale {
            self.remove_flow(&key);
        }
        self.reassembler.expire(now);
    }

    fn pressure_sweep(&mut self, now: Instant) {
        if self
            .last_pressure_sweep
            .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(1))
        {
            return;
        }
        self.last_pressure_sweep = Some(now);
        self.sweep(now, MIN_REUSE_IDLE);
    }

    pub(crate) fn remove_session(&mut self, session: u64) {
        let keys: Vec<FlowKey> = self
            .tx
            .keys()
            .filter(|k| k.session == session)
            .cloned()
            .collect();
        for key in keys {
            self.remove_flow(&key);
        }
    }

    fn flow(&mut self, key: &FlowKey, now: Instant) -> Option<&mut TxFlow> {
        if !self.tx.contains_key(key) {
            if self.tx.len() >= self.tx_capacity {
                self.pressure_sweep(now);
                if self.tx.len() >= self.tx_capacity {
                    return None;
                }
            }
            self.tx.insert(
                key.clone(),
                TxFlow {
                    id: 0,
                    acked: false,
                    last_used: now,
                    uplink_seen: false,
                    quic: None,
                    blocked: false,
                },
            );
        }
        let flow = self.tx.get_mut(key)?;
        flow.last_used = now;
        Some(flow)
    }

    pub(crate) fn observe_uplink(
        &mut self,
        key: &FlowKey,
        packet: &[u8],
        block_quic: bool,
        now: Instant,
    ) -> bool {
        let block_port = key.dest.port() == QUIC_BLOCK_PORT;
        let blocked = {
            let Some(flow) = self.flow(key, now) else {
                let blocked = block_quic && block_port && classify_quic_initial(packet).is_some();
                if blocked {
                    self.counters
                        .dropped_blocked
                        .fetch_add(1, Ordering::Relaxed);
                }
                return !blocked;
            };
            if !flow.uplink_seen {
                flow.uplink_seen = true;
                if classify_quic_initial(packet).is_some() {
                    flow.quic = Some(QuicFlow {
                        up: baseline(packet.len()),
                        #[cfg(test)]
                        down: None,
                    });
                    flow.blocked = block_quic && block_port;
                }
            }
            flow.blocked
        };
        if blocked {
            self.counters
                .dropped_blocked
                .fetch_add(1, Ordering::Relaxed);
        }
        !blocked
    }

    pub(crate) fn encode(
        &mut self,
        key: &FlowKey,
        payload: &[u8],
        direction: Direction,
        max_datagram: usize,
        now: Instant,
        out: &mut Vec<Bytes>,
    ) -> bool {
        if payload.len() > MAX_UDP_PAYLOAD {
            return false;
        }
        let mut quic = None;
        let (id, acked) = match self.flow(key, now) {
            Some(flow) => {
                if flow.blocked {
                    self.counters
                        .dropped_blocked
                        .fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                if let Some(state) = &mut flow.quic {
                    #[cfg(test)]
                    if direction == Direction::Down && is_long_header(payload) {
                        let seen = baseline(payload.len());
                        state.down = Some(state.down.unwrap_or(state.up).max(seen));
                    }
                    quic = Some(match direction {
                        Direction::Up => state.up,
                        #[cfg(test)]
                        Direction::Down => state.down.unwrap_or(state.up),
                    });
                }
                (flow.id, flow.acked)
            }
            None => (0, false),
        };
        let id = if id == 0 && self.tx.contains_key(key) {
            let mut id = self.allocate_id(now);
            if id == 0 && self.peer_table > 0 {
                self.pressure_sweep(now);
                id = self.allocate_id(now);
            }
            if id != 0 {
                self.tx_ids.insert(id, key.clone());
                if let Some(flow) = self.tx.get_mut(key) {
                    flow.id = id;
                }
            }
            id
        } else {
            id
        };

        let compact = id != 0 && acked;
        if compact {
            let (head, len) = varint(id << 2 | FORM_COMPACT);
            if len + payload.len() <= max_datagram {
                let mut dg = BytesMut::with_capacity(len + payload.len());
                if let Some(h) = head.get(..len) {
                    dg.put_slice(h);
                }
                dg.put_slice(payload);
                out.push(dg.freeze());
                self.counters.tx_compact.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }

        let mut head = Vec::with_capacity(32);
        if compact {
            put_varint(&mut head, id << 2 | FORM_COMPACT);
        } else {
            put_varint(&mut head, key.session << 2 | FORM_FULL);
            put_varint(&mut head, id);
            if encode_socks5_address(&key.dest, &mut head).is_err() {
                return false;
            }
        }
        if head.len() + payload.len() <= max_datagram {
            let mut dg = BytesMut::with_capacity(head.len() + payload.len());
            dg.put_slice(&head);
            dg.put_slice(payload);
            out.push(dg.freeze());
            let c = if compact {
                &self.counters.tx_compact
            } else {
                &self.counters.tx_full
            };
            c.fetch_add(1, Ordering::Relaxed);
            return true;
        }

        if let Some(base) = quic
            && !is_long_header(payload)
            && payload.len() > usize::from(base)
        {
            return false;
        }

        self.encode_fragmented(id, &head, payload, max_datagram, out)
    }

    fn encode_fragmented(
        &mut self,
        id: u64,
        head: &[u8],
        payload: &[u8],
        max_datagram: usize,
        out: &mut Vec<Bytes>,
    ) -> bool {
        let mut frag_head = Vec::with_capacity(12);
        put_varint(&mut frag_head, id << 2 | FORM_FRAGMENT);
        let packet_id = self.next_packet_id;
        self.next_packet_id = self.next_packet_id.wrapping_add(1);
        frag_head.extend_from_slice(&packet_id.to_be_bytes());
        let overhead = frag_head.len() + 2;
        let Some(piece) = max_datagram.checked_sub(overhead).filter(|p| *p > 0) else {
            return false;
        };
        let total = head.len() + payload.len();
        let Ok(count) = u8::try_from(total.div_ceil(piece)) else {
            return false;
        };
        let mut offset = 0usize;
        for index in 0..count {
            let take = piece.min(total - offset);
            let mut dg = BytesMut::with_capacity(overhead + take);
            dg.put_slice(&frag_head);
            dg.put_u8(index);
            dg.put_u8(count);
            let end = offset + take;
            if offset < head.len()
                && let Some(hs) = head.get(offset..end.min(head.len()))
            {
                dg.put_slice(hs);
            }
            if end > head.len() {
                let p_start = offset.saturating_sub(head.len());
                let p_end = end - head.len();
                if let Some(ps) = payload.get(p_start..p_end) {
                    dg.put_slice(ps);
                }
            }
            offset = end;
            out.push(dg.freeze());
        }
        true
    }

    fn control(flow: u64, op: u8) -> Bytes {
        let mut out = Vec::with_capacity(9);
        put_varint(&mut out, flow << 2 | FORM_CONTROL);
        out.push(op);
        Bytes::from(out)
    }

    fn may_reset(&mut self, flow: u64, now: Instant) -> bool {
        if self
            .recent_resets
            .iter()
            .flatten()
            .any(|&(recent, at)| recent == flow && now.saturating_duration_since(at) < RESET_REPEAT)
        {
            return false;
        }
        let refilled = self.reset_refilled.get_or_insert(now);
        let intervals = (now.saturating_duration_since(*refilled).as_millis()
            / RESET_REFILL_INTERVAL.as_millis()) as u32;
        if intervals > 0 {
            self.reset_tokens = self.reset_tokens.saturating_add(intervals).min(RESET_BURST);
            *refilled += RESET_REFILL_INTERVAL * intervals;
        }
        if self.reset_tokens == 0 {
            return false;
        }
        self.reset_tokens -= 1;
        if let Some(slot) = self.recent_resets.get_mut(self.next_reset) {
            *slot = Some((flow, now));
        }
        self.next_reset = (self.next_reset + 1) % RESET_MEMORY;
        true
    }

    pub(crate) fn receive(
        &mut self,
        datagram: Bytes,
        now: Instant,
        replies: &mut Vec<Bytes>,
    ) -> Option<Received> {
        self.receive_inner(datagram, now, replies, false)
    }

    fn receive_inner(
        &mut self,
        datagram: Bytes,
        now: Instant,
        replies: &mut Vec<Bytes>,
        reassembled: bool,
    ) -> Option<Received> {
        let (first, used) = get_varint(&datagram)?;
        let id = first >> 2;
        let body = datagram.slice(used..);
        match first & 3 {
            FORM_COMPACT => {
                let Some(flow) = self.rx.get(&id) else {
                    if self.may_reset(id, now) {
                        replies.push(Self::control(id, OP_FLOW_RESET));
                    }
                    return None;
                };
                self.counters.rx_compact.fetch_add(1, Ordering::Relaxed);
                Some(Received {
                    session: flow.session,
                    dest: flow.dest.clone(),
                    payload: body,
                })
            }
            FORM_FULL => {
                let (bind, used) = get_varint(&body)?;
                let body_tail = body.get(used..)?;
                let (dest, rest) = decode_socks5_address(body_tail)?;
                let payload = body.slice(body.len() - rest.len()..);
                if bind != 0 && bind <= self.local_table {
                    let ack = match self.rx.get_mut(&bind) {
                        Some(flow) if flow.session == id && flow.dest == dest => {
                            let due =
                                now.saturating_duration_since(flow.last_ack) >= REACK_INTERVAL;
                            if due {
                                flow.last_ack = now;
                            }
                            due
                        }
                        _ => {
                            self.rx.insert(
                                bind,
                                RxFlow {
                                    session: id,
                                    dest: dest.clone(),
                                    last_ack: now,
                                },
                            );
                            true
                        }
                    };
                    if ack {
                        replies.push(Self::control(bind, OP_FLOW_ACK));
                    }
                }
                self.counters.rx_full.fetch_add(1, Ordering::Relaxed);
                Some(Received {
                    session: id,
                    dest,
                    payload,
                })
            }
            FORM_FRAGMENT => {
                if reassembled {
                    return None;
                }
                let (header4, rest_body) = body.as_ref().split_first_chunk::<4>()?;
                if rest_body.is_empty() {
                    return None;
                }
                let packet_id = u16::from_be_bytes([header4[0], header4[1]]);
                let (index, count) = (header4[2], header4[3]);
                let whole =
                    self.reassembler
                        .add((id, packet_id), index, count, body.slice(4..), now)?;
                self.receive_inner(whole, now, replies, true)
            }
            _ => {
                let [op] = *body.as_ref() else {
                    return None;
                };
                match op {
                    OP_FLOW_ACK => {
                        if let Some(flow) =
                            self.tx_ids.get(&id).and_then(|key| self.tx.get_mut(key))
                        {
                            flow.acked = true;
                        }
                    }
                    OP_FLOW_RESET => {
                        if let Some(flow) =
                            self.tx_ids.get(&id).and_then(|key| self.tx.get_mut(key))
                        {
                            flow.acked = false;
                        }
                    }
                    _ => {}
                }
                None
            }
        }
    }
}

fn baseline(length: usize) -> u16 {
    length.clamp(MIN_INITIAL_DATAGRAM, usize::from(u16::MAX)) as u16
}
