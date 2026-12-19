//! Learns what a server path carries towards the client and picks the receive rate the next
//! tunnel declares in its hello (`down: auto`, the default when no `down` is configured).
//!
//! A server whose controller is Brutal sends at a declared rate and does not back off on loss;
//! one with BBR ignores the declaration, and a tunnel that declares nothing gets BBR from
//! either. BBR is the better choice on a clean path (it is not capped), Brutal on a path that
//! loses packets at random, where BBR's rate collapses. So a tunnel declares nothing until the
//! downlink is seen losing packets, judged by the same rule that drives the `auto` QUIC policy
//! ([`LossGate`], on what the server sent and the path lost), and then twice the best goodput
//! seen recently: what BBR's Startup offers a path it has not measured yet, and what Rose's
//! Brutal survives with half of its packets lost.
//!
//! A declaration is fixed for a tunnel's life (the protocol has no rate update), so a new one
//! is applied by retiring the tunnel: new streams go to a fresh one and the old one lives until
//! its last stream ends. Only the tunnel that has not been retired learns.

use std::sync::Mutex;
use std::time::Instant;

use super::congestion::{HISTORY_SECS, MAX_SERVER_DECLARED_RATE, MIN_ACK_RATE, MIN_BRUTAL_RATE};
use super::hop::AVOID_TIME;
use super::wire::{AUTO_ENTER_LOSS, AUTO_MIN_HOLD, AUTO_MIN_SAMPLES, LossGate};
use crate::util::lock;

/// The declaration over the best recent goodput: BBR's Startup gain, and what Rose's Brutal
/// survives with half of its packets lost.
const STARTUP_GAIN: f64 = 2.0;
/// Step up factor when a declared Brutal tunnel saturates its declaration: reaches gigabit
/// lines in two hops from the initial floor instead of nine.
const RAMP_GAIN: f64 = 4.0;
/// Goodput within this factor of the declaration means the declaration, not the path, was the
/// limit: BBR's full-bandwidth growth.
const FULL_BANDWIDTH_GROWTH: f64 = 1.25;
/// Initial goodput floor (8 MB/s -> 16 MB/s = 128 Mbps declared) when a cold BBR tunnel
/// detects loss: BBR collapses under random loss, so multiplying its collapsed throughput by 2
/// would otherwise stall ramp-up for ~30 s.
const INITIAL_LOSSY_GOODPUT: u64 = 8_000_000;
/// Below this fraction of deliverable rate a Brutal tunnel is app-limited rather than
/// over-sending the path, so downlink loss still reflects the path and refreshes the hold.
const APP_LIMITED_FRACTION: f64 = 0.25;

fn clamp(rate: f64) -> u64 {
    (rate as u64).clamp(MIN_BRUTAL_RATE, MAX_SERVER_DECLARED_RATE)
}

#[derive(Default)]
struct State {
    best: f64,
    best_at: Option<Instant>,
    lossy_at: Option<Instant>,
    /// The fraction of the downlink's packets lost under BBR when it was judged lossy: the
    /// path's own loss, which BBR at its collapsed rate does not add to.
    path_loss: f64,
    /// Set once `settle` measured a real path ceiling below [`INITIAL_LOSSY_GOODPUT`], so a
    /// slow link does not bounce back up to the cold-start floor on re-entry.
    settled: bool,
}

impl State {
    /// The best goodput seen, halved for every [`AVOID_TIME`] since: what a path carried is
    /// remembered as long as a dead port is avoided.
    fn best(&self, now: Instant) -> f64 {
        let Some(at) = self.best_at else {
            return 0.0;
        };
        let age = now.saturating_duration_since(at).as_secs_f64();
        self.best * 0.5f64.powf(age / AVOID_TIME.as_secs_f64())
    }

    fn lossy(&self, now: Instant) -> bool {
        self.lossy_at
            .is_some_and(|at| now.saturating_duration_since(at) < AUTO_MIN_HOLD)
    }

    fn target(&self, now: Instant) -> u64 {
        if self.lossy(now) {
            clamp(self.best(now) * STARTUP_GAIN)
        } else {
            0
        }
    }
}

/// Per outbound: the receive rate new tunnels declare.
#[derive(Default)]
pub(crate) struct RateMemory {
    state: Mutex<State>,
}

impl RateMemory {
    /// What the next tunnel declares, in bytes per second; 0 declares nothing.
    pub(crate) fn declare(&self) -> u64 {
        lock(&self.state).target(Instant::now())
    }

    fn target(&self, now: Instant) -> u64 {
        lock(&self.state).target(now)
    }

    fn note_goodput(&self, now: Instant, rate: f64) {
        let mut st = lock(&self.state);
        if rate >= st.best(now) {
            st.best = rate;
            st.best_at = Some(now);
            if rate >= INITIAL_LOSSY_GOODPUT as f64 {
                st.settled = false;
            }
        }
    }

    /// The path delivered only `rate` while the server sent at what was declared.
    fn settle(&self, now: Instant, rate: f64) {
        let mut st = lock(&self.state);
        st.best = rate;
        st.best_at = Some(now);
        st.settled = true;
    }

    fn note_lossy(&self, now: Instant, path_loss: f64) {
        let mut st = lock(&self.state);
        st.lossy_at = Some(now);
        st.path_loss = path_loss;
        if !st.settled && st.best(now) < INITIAL_LOSSY_GOODPUT as f64 {
            st.best = INITIAL_LOSSY_GOODPUT as f64;
            st.best_at = Some(now);
        }
    }

    /// Extends an active lossy verdict when app-limited Brutal traffic still sees path loss.
    fn refresh_lossy(&self, now: Instant) {
        let mut st = lock(&self.state);
        if st.lossy(now) {
            st.lossy_at = Some(now);
        }
    }

    /// What a Brutal server sending at `declared` gets through the path's own loss: it
    /// makes up for loss only down to an acknowledged fraction of [`MIN_ACK_RATE`].
    fn deliverable(&self, declared: f64) -> f64 {
        let kept = 1.0 - lock(&self.state).path_loss;
        declared * (kept / MIN_ACK_RATE).min(1.0)
    }
}

/// Per tunnel: one sample a second of what the connection received.
pub(crate) struct RateProbe {
    declared: u64,
    prev_at: Instant,
    prev_bytes: u64,
    prev_datagrams: u64,
    prev_gaps: u64,
    prev_rate: Option<f64>,
    gate: LossGate,
    peak: f64,
    busy: u64,
    received: u64,
    missing: u64,
}

impl RateProbe {
    pub(crate) fn new(declared: u64, now: Instant, stats: &quinn::ConnectionStats) -> Self {
        Self {
            declared,
            prev_at: now,
            prev_bytes: stats.udp_rx.bytes,
            prev_datagrams: stats.udp_rx.datagrams,
            prev_gaps: stats.path.rx_gaps,
            prev_rate: None,
            gate: LossGate::new(),
            peak: 0.0,
            busy: 0,
            received: 0,
            missing: 0,
        }
    }

    /// Whether this tunnel declared nothing (BBR) and is probing downlink packet loss.
    pub(crate) fn is_probing_loss(&self) -> bool {
        self.declared == 0
    }

    /// Sub-second downlink loss check for an undeclared (BBR) tunnel; true when loss crossed
    /// [`LossGate`] and the tunnel should retire immediately to Brutal.
    pub(crate) fn sample_loss(
        &mut self,
        memory: &RateMemory,
        now: Instant,
        stats: &quinn::ConnectionStats,
    ) -> bool {
        self.sample_loss_counts(memory, now, stats.udp_rx.datagrams, stats.path.rx_gaps)
    }

    fn sample_loss_counts(
        &mut self,
        memory: &RateMemory,
        now: Instant,
        datagrams: u64,
        gaps: u64,
    ) -> bool {
        if self.declared != 0 {
            return false;
        }
        let received = datagrams.saturating_sub(self.prev_datagrams);
        let missing = gaps.saturating_sub(self.prev_gaps);
        self.prev_datagrams = datagrams;
        self.prev_gaps = gaps;
        // Under BBR the losses are the path's own; under Brutal they include the excess
        // the server was told to send, so only a tunnel that declared nothing enters lossy.
        self.received = self.received.saturating_add(received);
        self.missing = self.missing.saturating_add(missing);
        if self.gate.update(received + missing, missing, now) {
            let total = self.received.saturating_add(self.missing);
            let path_loss = if total > 0 {
                self.missing as f64 / total as f64
            } else {
                0.0
            };
            memory.note_lossy(now, path_loss);
        }
        memory.target(now) > 0
    }

    /// Feeds the connection's counters; true when the tunnel should be retired so that new
    /// streams get one declaring the new target.
    pub(crate) fn sample(
        &mut self,
        memory: &RateMemory,
        now: Instant,
        stats: &quinn::ConnectionStats,
    ) -> bool {
        self.sample_counts(
            memory,
            now,
            stats.udp_rx.bytes,
            stats.udp_rx.datagrams,
            stats.path.rx_gaps,
        )
    }

    fn sample_counts(
        &mut self,
        memory: &RateMemory,
        now: Instant,
        bytes: u64,
        datagrams: u64,
        gaps: u64,
    ) -> bool {
        let secs = now.saturating_duration_since(self.prev_at).as_secs_f64();
        if secs <= 0.0 {
            return false;
        }
        let rate = bytes.saturating_sub(self.prev_bytes) as f64 / secs;
        self.prev_at = now;
        self.prev_bytes = bytes;

        if self.declared == 0 {
            let retire = self.sample_loss_counts(memory, now, datagrams, gaps);
            if let Some(prev) = self.prev_rate.replace(rate) {
                let smooth = (prev + rate) / 2.0;
                memory.note_goodput(now, smooth);
            }
            return retire;
        }

        let received = datagrams.saturating_sub(self.prev_datagrams);
        let missing = gaps.saturating_sub(self.prev_gaps);
        self.prev_datagrams = datagrams;
        self.prev_gaps = gaps;

        let declared = self.declared as f64;
        let deliverable = memory.deliverable(declared);
        // If even the first second saturates the declaration, step up immediately without
        // waiting for a second sample to smooth.
        let Some(prev) = self.prev_rate.replace(rate) else {
            if rate * FULL_BANDWIDTH_GROWTH >= deliverable {
                memory.note_goodput(now, declared * (RAMP_GAIN / STARTUP_GAIN));
                let target = memory.target(now);
                return target == 0 || target as f64 >= declared * STARTUP_GAIN;
            }
            return false;
        };

        let smooth = (prev + rate) / 2.0;
        memory.note_goodput(now, smooth);

        if smooth * FULL_BANDWIDTH_GROWTH >= deliverable {
            // The path carried what was declared, less its own loss, and may carry more.
            memory.note_goodput(now, declared * (RAMP_GAIN / STARTUP_GAIN));
        } else {
            // While clearly below the declared capacity (app-limited, not over-sending),
            // fresh downlink loss still comes from the path and refreshes the hold.
            if smooth < deliverable * APP_LIMITED_FRACTION {
                self.received = self.received.saturating_add(received);
                self.missing = self.missing.saturating_add(missing);
                let total = self.received.saturating_add(self.missing);
                if total >= AUTO_MIN_SAMPLES {
                    let loss = self.missing as f64 / total as f64;
                    self.received = 0;
                    self.missing = 0;
                    if loss >= AUTO_ENTER_LOSS {
                        memory.refresh_lossy(now);
                    }
                }
            }
            if smooth >= MIN_BRUTAL_RATE as f64 {
                self.busy += 1;
                self.peak = self.peak.max(smooth);
                if self.busy >= HISTORY_SECS
                    && self.peak * STARTUP_GAIN * FULL_BANDWIDTH_GROWTH < deliverable
                {
                    // The server sent at the declared rate for seconds and the path delivered
                    // well under half of it: declare twice what it delivered.
                    memory.settle(now, self.peak);
                    return true;
                }
            }
        }
        let target = memory.target(now);
        target == 0 || target as f64 >= declared * STARTUP_GAIN
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    struct Feed {
        at: Instant,
        bytes: u64,
        datagrams: u64,
        gaps: u64,
    }

    impl Feed {
        fn new() -> Self {
            Self {
                at: Instant::now(),
                bytes: 0,
                datagrams: 0,
                gaps: 0,
            }
        }

        fn probe(&self, memory: &RateMemory) -> RateProbe {
            let mut p = RateProbe::new(memory.target(self.at), self.at, &Default::default());
            p.prev_bytes = self.bytes;
            p.prev_datagrams = self.datagrams;
            p.prev_gaps = self.gaps;
            p
        }

        /// `secs` seconds at `rate` B/s in 1250-byte datagrams with `loss` of them missing;
        /// true when the probe asked for retirement.
        fn run(
            &mut self,
            p: &mut RateProbe,
            m: &RateMemory,
            rate: u64,
            loss: f64,
            secs: u32,
        ) -> bool {
            let mut retire = false;
            for _ in 0..secs {
                self.at += Duration::from_secs(1);
                self.bytes += rate;
                let got = rate / 1250;
                self.datagrams += got;
                self.gaps += (got as f64 * loss / (1.0 - loss)) as u64;
                retire |= p.sample_counts(m, self.at, self.bytes, self.datagrams, self.gaps);
            }
            retire
        }
    }

    #[test]
    fn clean_path_declares_nothing() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        assert!(!f.run(&mut p, &m, 2_500_000, 0.001, 30));
        assert_eq!(m.target(f.at), 0);
    }

    #[test]
    fn sub_second_loss_triggers_retirement_at_initial_floor() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        f.at += Duration::from_millis(250);
        f.datagrams += 45;
        f.gaps += 15;
        assert!(p.sample_loss_counts(&m, f.at, f.datagrams, f.gaps));
        assert_eq!(m.target(f.at), INITIAL_LOSSY_GOODPUT * 2);
    }

    #[test]
    fn saturated_declaration_ramps_fourfold_in_one_second() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        assert!(f.run(&mut p, &m, 1_000_000, 0.05, 1));
        assert_eq!(m.target(f.at), 16_000_000);

        // One saturated second at 16 MB/s steps straight to 64 MB/s, then 256 MB/s.
        let mut q = f.probe(&m);
        assert!(f.run(&mut q, &m, 15_000_000, 0.05, 1));
        assert_eq!(m.target(f.at), 64_000_000);

        let mut r = f.probe(&m);
        assert!(f.run(&mut r, &m, 60_000_000, 0.05, 1));
        assert_eq!(m.target(f.at), 256_000_000);
    }

    #[test]
    fn declaration_steps_up_through_heavy_path_loss() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        assert!(f.run(&mut p, &m, 100_000, 0.4, 1));
        assert_eq!(m.target(f.at), 16_000_000);
        // Brutal gets 1.25 x 60 % = 75 % of the declaration through 40 % path loss (12 MB/s).
        let mut q = f.probe(&m);
        assert!(f.run(&mut q, &m, 12_000_000, 0.4, 1));
        assert_eq!(m.target(f.at), 64_000_000);
    }

    #[test]
    fn heavy_random_loss_settles() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        f.run(&mut p, &m, 20_000_000, 0.05, 3);
        // Declared 40 MB/s; the path carries 18 MB/s (45 % of the declaration).
        let mut q = f.probe(&m);
        assert!(!f.run(&mut q, &m, 18_000_000, 0.5, 20));
        // The remembered 20 MB/s only decays (a half-life of ten minutes) and is not lowered.
        let target = m.target(f.at);
        assert!((38_000_000..=40_000_000).contains(&target), "{target}");
    }

    #[test]
    fn slow_lossy_path_settles_below_floor_and_stays_settled() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        assert!(f.run(&mut p, &m, 1_000_000, 0.05, 1));
        assert_eq!(m.target(f.at), 16_000_000);

        let mut q = f.probe(&m);
        assert!(f.run(&mut q, &m, 1_000_000, 0.8, 10));
        assert_eq!(m.target(f.at), 2_000_000);

        // After idle expiry, re-entering lossy on a known slow path does not jump back to 16 MB/s.
        f.at += AUTO_MIN_HOLD;
        assert_eq!(m.target(f.at), 0);
        let mut r = f.probe(&m);
        assert!(f.run(&mut r, &m, 1_000_000, 0.1, 1));
        assert!(
            m.target(f.at) <= 2_000_000,
            "target bounced to {}",
            m.target(f.at)
        );
        assert!(f.run(&mut r, &m, 1_000_000, 0.1, 1));
        assert_eq!(m.target(f.at), 2_000_000);
    }

    #[test]
    fn app_limited_loss_refreshes_hold_while_clean_traffic_expires() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        assert!(f.run(&mut p, &m, 1_000_000, 0.1, 1));
        assert_eq!(m.target(f.at), 16_000_000);

        // Light app-limited traffic (< 25 % of deliverable) with ongoing 10 % loss refreshes hold.
        let mut q = f.probe(&m);
        f.at += AUTO_MIN_HOLD - Duration::from_secs(10);
        q.prev_at = f.at;
        let _ = f.run(&mut q, &m, 200_000, 0.1, 2);
        f.at += Duration::from_secs(20);
        assert!(m.target(f.at) > 0, "lossy hold should have been refreshed");

        // Clean app-limited traffic does not refresh the hold, so it expires after AUTO_MIN_HOLD.
        f.at += AUTO_MIN_HOLD - Duration::from_secs(30);
        q.prev_at = f.at;
        let _ = f.run(&mut q, &m, 200_000, 0.001, 2);
        f.at += Duration::from_secs(40);
        assert_eq!(m.target(f.at), 0);
    }

    #[test]
    fn lossy_verdict_expires() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        assert!(f.run(&mut p, &m, 10_000_000, 0.05, 3));
        let mut q = f.probe(&m);
        assert!(!f.run(&mut q, &m, 10_000_000, 0.5, 60));
        f.at += AUTO_MIN_HOLD;
        assert_eq!(m.target(f.at), 0);
        assert!(f.run(&mut q, &m, 10_000_000, 0.5, 1));
    }

    #[test]
    fn idle_tunnel_learns_nothing() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        assert!(!f.run(&mut p, &m, 0, 0.0, 30));
        assert_eq!(m.target(f.at), 0);
    }
}
