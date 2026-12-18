use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use concord_quic::{BbrProfile, bbr_factory as concord_bbr_factory};
use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;
use quinn_proto::congestion::{AckedSendTime, DeliveryRecord, PacketSent};

use super::hop::HopShared;

pub(crate) const MIN_BRUTAL_RATE: u64 = 65_536;
pub(crate) const MAX_SERVER_DECLARED_RATE: u64 = 1_250_000_000;
const SLOT_COUNT: usize = 6;
pub(crate) const HISTORY_SECS: u64 = 5;
const MIN_SAMPLE_PACKETS: u64 = 50;
pub(crate) const MIN_ACK_RATE: f64 = 0.8;
const INITIAL_WINDOW_PACKETS: u64 = 10;
const MAX_BURST_TIME_SECS: f64 = 0.004;
const MAX_BURST_PACKETS: u64 = 10;
const WINDOW_SLACK_SECS: f64 = 0.025;
const LOSS_BUDGET_PACKETS: f64 = 600.0;
const MIN_PACING_DELAY: Duration = Duration::from_millis(1);
const BBR_INITIAL_PACKETS: u64 = 32;

pub(crate) fn is_configurable_rate(bytes_per_second: u64) -> bool {
    bytes_per_second == 0 || bytes_per_second >= MIN_BRUTAL_RATE
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum CongestionControl {
    #[default]
    Bbr,
    Cubic,
    Brutal,
}

impl CongestionControl {
    pub(crate) fn parse(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "cubic" => Self::Cubic,
            "brutal" => Self::Brutal,
            _ => Self::Bbr,
        }
    }
}

pub(crate) fn bbr_factory(mtu: u16) -> Arc<dyn ControllerFactory + Send + Sync + 'static> {
    concord_bbr_factory(BbrProfile::Standard, BBR_INITIAL_PACKETS * u64::from(mtu))
}

pub(crate) fn cubic_factory() -> Arc<dyn ControllerFactory + Send + Sync + 'static> {
    Arc::new(quinn::congestion::CubicConfig::default())
}

#[derive(Debug, Default)]
struct BrutalShared {
    rate: AtomicU64,
}

#[derive(Clone, Debug)]
pub(crate) struct BrutalHandle {
    shared: Arc<BrutalShared>,
}

impl BrutalHandle {
    #[cfg(test)]
    pub(crate) fn rate(&self) -> u64 {
        self.shared.rate.load(Ordering::Relaxed)
    }

    pub(crate) fn set_rate(&self, bytes_per_second: u64) {
        self.shared.rate.store(bytes_per_second, Ordering::Relaxed);
    }
}

pub(crate) struct BrutalFactory {
    shared: Arc<BrutalShared>,
}

impl BrutalFactory {
    pub(crate) fn new(bytes_per_second: u64) -> Arc<Self> {
        Arc::new(Self {
            shared: Arc::new(BrutalShared {
                rate: AtomicU64::new(bytes_per_second),
            }),
        })
    }

    pub(crate) fn handle(&self) -> BrutalHandle {
        BrutalHandle {
            shared: self.shared.clone(),
        }
    }
}

impl ControllerFactory for BrutalFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BudBrutal::new(self.shared.clone(), now, current_mtu))
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Slot {
    stamp: u64,
    acked: u64,
    lost: u64,
    packets: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct BudBrutal {
    shared: Arc<BrutalShared>,
    mtu: u64,
    epoch: Instant,
    slots: [Slot; SLOT_COUNT],
    ack_rate: f64,
    loss: f64,
    smoothed_rtt: Option<Duration>,
}

impl BudBrutal {
    fn new(shared: Arc<BrutalShared>, now: Instant, mtu: u16) -> Self {
        Self {
            shared,
            mtu: u64::from(mtu).max(1200),
            epoch: now,
            slots: [Slot::default(); SLOT_COUNT],
            ack_rate: 1.0,
            loss: 0.0,
            smoothed_rtt: None,
        }
    }

    fn slot_mut(&mut self, now: Instant) -> Option<&mut Slot> {
        let sec = now.saturating_duration_since(self.epoch).as_secs();
        let stamp = sec + 1;
        let idx = (sec as usize) % SLOT_COUNT;
        let slot = self.slots.get_mut(idx)?;
        if slot.stamp != stamp {
            *slot = Slot {
                stamp,
                acked: 0,
                lost: 0,
                packets: 0,
            };
        }
        Some(slot)
    }

    fn refresh(&mut self, now: Instant) {
        let min_sec = now
            .saturating_duration_since(self.epoch)
            .as_secs()
            .saturating_sub(HISTORY_SECS - 1);
        let min_stamp = min_sec + 1;
        let (mut acked, mut lost, mut packets) = (0u64, 0u64, 0u64);
        for slot in &self.slots {
            if slot.stamp >= min_stamp {
                acked = acked.saturating_add(slot.acked);
                lost = lost.saturating_add(slot.lost);
                packets = packets.saturating_add(slot.packets);
            }
        }
        let total = acked.saturating_add(lost);
        if packets >= MIN_SAMPLE_PACKETS && total > 0 {
            self.ack_rate = (acked as f64 / total as f64).max(MIN_ACK_RATE);
            self.loss = lost as f64 / total as f64;
        } else {
            self.ack_rate = 1.0;
            self.loss = 0.0;
        }
    }

    pub(crate) fn pacing_bytes_per_sec(&self) -> f64 {
        let rate = self
            .shared
            .rate
            .load(Ordering::Relaxed)
            .max(MIN_BRUTAL_RATE);
        rate as f64 / self.ack_rate
    }
}

impl Controller for BudBrutal {
    fn on_packet_sent(&mut self, _now: Instant, _packet: PacketSent) -> Option<DeliveryRecord> {
        None
    }

    fn mark_app_limited(&mut self, _boundary: [u64; 3]) {}

    fn on_packet_lost(
        &mut self,
        lost_bytes: u16,
        _packet_number: u64,
        now: Instant,
        _record: Option<&DeliveryRecord>,
    ) {
        if let Some(slot) = self.slot_mut(now) {
            slot.lost = slot.lost.saturating_add(u64::from(lost_bytes));
            slot.packets = slot.packets.saturating_add(1);
        }
        self.refresh(now);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        _sent: AckedSendTime,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.smoothed_rtt = Some(rtt.get());
        if let Some(slot) = self.slot_mut(now) {
            slot.acked = slot.acked.saturating_add(bytes);
            slot.packets = slot.packets.saturating_add(1);
        }
        self.refresh(now);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        _prior_in_flight: u64,
        _path_min_rtt: Option<Duration>,
        _next_packet_numbers: [u64; 3],
    ) {
        self.refresh(now);
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu).max(1200);
    }

    fn window(&self) -> u64 {
        let min_win = INITIAL_WINDOW_PACKETS * self.mtu;
        let Some(rtt) = self.smoothed_rtt else {
            return min_win;
        };
        let pacing = self.pacing_bytes_per_sec();
        let bdp = pacing * (2.0 * rtt.as_secs_f64() + WINDOW_SLACK_SECS);
        let loss_cap = if self.loss > 0.0 {
            (LOSS_BUDGET_PACKETS * self.mtu as f64) / self.loss
        } else {
            f64::INFINITY
        };
        ((bdp.min(loss_cap) as u64).saturating_add(self.mtu)).max(min_win)
    }

    fn metrics(&self, _path_min_rtt: Option<Duration>) -> ControllerMetrics {
        let pacing_bps = self.pacing_bytes_per_sec();
        let pacing_bits = (pacing_bps * 8.0) as u64;
        let burst =
            (pacing_bps * MAX_BURST_TIME_SECS).max((MAX_BURST_PACKETS * self.mtu) as f64) as u64;
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(pacing_bits.max(1));
        metrics.send_quantum = Some(burst.max(self.mtu));
        metrics.min_pacing_delay = Some(MIN_PACING_DELAY);
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW_PACKETS * self.mtu
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Default)]
pub(crate) struct ClosePass {
    open: AtomicBool,
}

impl ClosePass {
    pub(crate) fn open(&self) {
        self.open.store(true, Ordering::Release);
    }

    pub(crate) fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }
}

pub(crate) struct WrappedFactory {
    inner: Arc<dyn ControllerFactory + Send + Sync + 'static>,
    hop: Option<Arc<HopShared>>,
    close_pass: Arc<ClosePass>,
}

impl WrappedFactory {
    pub(crate) fn new(
        inner: Arc<dyn ControllerFactory + Send + Sync + 'static>,
        hop: Option<Arc<HopShared>>,
        close_pass: Arc<ClosePass>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            hop,
            close_pass,
        })
    }
}

impl ControllerFactory for WrappedFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(WrappedController {
            inner: self.inner.clone().build(now, current_mtu),
            hop: self.hop.clone(),
            close_pass: self.close_pass.clone(),
            in_flight: 0,
            mtu: u64::from(current_mtu),
        })
    }

    fn build_migrated(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(WrappedController {
            inner: self.inner.clone().build_migrated(now, current_mtu),
            hop: self.hop.clone(),
            close_pass: self.close_pass.clone(),
            in_flight: 0,
            mtu: u64::from(current_mtu),
        })
    }
}

struct WrappedController {
    inner: Box<dyn Controller>,
    hop: Option<Arc<HopShared>>,
    close_pass: Arc<ClosePass>,
    in_flight: u64,
    mtu: u64,
}

impl Controller for WrappedController {
    fn on_packet_sent(&mut self, now: Instant, packet: PacketSent) -> Option<DeliveryRecord> {
        self.in_flight = self.in_flight.saturating_add(packet.bytes);
        if let Some(hop) = &self.hop
            && self.in_flight > self.inner.window()
        {
            hop.kick.consume();
        }
        self.inner.on_packet_sent(now, packet)
    }

    fn mark_app_limited(&mut self, boundary: [u64; 3]) {
        self.inner.mark_app_limited(boundary);
    }

    fn on_packet_lost(
        &mut self,
        lost_bytes: u16,
        packet_number: u64,
        now: Instant,
        record: Option<&DeliveryRecord>,
    ) {
        self.in_flight = self.in_flight.saturating_sub(u64::from(lost_bytes));
        self.inner
            .on_packet_lost(lost_bytes, packet_number, now, record);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: AckedSendTime,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        if let Some(hop) = &self.hop {
            hop.record_ack();
        }
        self.in_flight = self.in_flight.saturating_sub(bytes);
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        prior_in_flight: u64,
        path_min_rtt: Option<Duration>,
        next_packet_numbers: [u64; 3],
    ) {
        self.in_flight = in_flight;
        self.inner.on_end_acks(
            now,
            in_flight,
            prior_in_flight,
            path_min_rtt,
            next_packet_numbers,
        );
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.in_flight = self.in_flight.saturating_sub(lost_bytes);
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
        self.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        if self.close_pass.is_open() {
            return u64::MAX;
        }
        let base = self.inner.window();
        if let Some(hop) = &self.hop
            && hop.kick.remaining() > 0
        {
            return base.max(self.in_flight.saturating_add(2 * self.mtu));
        }
        base
    }

    fn metrics(&self, path_min_rtt: Option<Duration>) -> ControllerMetrics {
        self.inner.metrics(path_min_rtt)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            inner: self.inner.clone_box(),
            hop: self.hop.clone(),
            close_pass: self.close_pass.clone(),
            in_flight: self.in_flight,
            mtu: self.mtu,
        })
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self.inner.into_any()
    }
}
