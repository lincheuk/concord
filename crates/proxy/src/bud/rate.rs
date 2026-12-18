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
use super::wire::{AUTO_MIN_HOLD, LossGate};
use crate::util::lock;

/// The declaration over the best recent goodput, and the step up from a declaration the path
/// carried in full: BBR's Startup gain.
const STARTUP_GAIN: f64 = 2.0;
/// Goodput within this factor of the declaration means the declaration, not the path, was the
/// limit: BBR's full-bandwidth growth.
const FULL_BANDWIDTH_GROWTH: f64 = 1.25;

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
        }
    }

    /// The path delivered only `rate` while the server sent at what was declared.
    fn settle(&self, now: Instant, rate: f64) {
        let mut st = lock(&self.state);
        st.best = rate;
        st.best_at = Some(now);
    }

    fn note_lossy(&self, now: Instant, path_loss: f64) {
        let mut st = lock(&self.state);
        st.lossy_at = Some(now);
        st.path_loss = path_loss;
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
        let received = datagrams.saturating_sub(self.prev_datagrams);
        let missing = gaps.saturating_sub(self.prev_gaps);
        self.prev_at = now;
        self.prev_bytes = bytes;
        self.prev_datagrams = datagrams;
        self.prev_gaps = gaps;
        // Two seconds smooth what a pacer and delayed acknowledgements make bursty.
        let Some(prev) = self.prev_rate.replace(rate) else {
            return false;
        };
        let smooth = (prev + rate) / 2.0;
        memory.note_goodput(now, smooth);

        if self.declared == 0 {
            // Under BBR the losses are the path's own; under Brutal they include the excess
            // the server was told to send, so only a tunnel that declared nothing judges.
            self.received += received;
            self.missing += missing;
            if self.gate.update(received + missing, missing, now) {
                let path_loss = self.missing as f64 / (self.received + self.missing) as f64;
                memory.note_lossy(now, path_loss);
            }
            return memory.target(now) > 0;
        }

        let declared = self.declared as f64;
        if smooth * FULL_BANDWIDTH_GROWTH >= memory.deliverable(declared) {
            // The path carried what was declared, less its own loss, and may carry more.
            memory.note_goodput(now, declared);
        } else if smooth >= MIN_BRUTAL_RATE as f64 {
            self.busy += 1;
            self.peak = self.peak.max(smooth);
            if self.busy >= HISTORY_SECS
                && self.peak * STARTUP_GAIN * FULL_BANDWIDTH_GROWTH < memory.deliverable(declared)
            {
                // The server sent at the declared rate for seconds and the path delivered
                // well under half of it: declare twice what it delivered.
                memory.settle(now, self.peak);
                return true;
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
    fn lossy_path_declares_twice_the_best_goodput() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        assert!(f.run(&mut p, &m, 1_000_000, 0.05, 3));
        assert_eq!(m.target(f.at), 2_000_000);
    }

    #[test]
    fn saturated_declaration_steps_up() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        f.run(&mut p, &m, 1_000_000, 0.05, 3);
        let mut q = f.probe(&m);
        assert!(f.run(&mut q, &m, 1_900_000, 0.3, 3));
        assert_eq!(m.target(f.at), 4_000_000);
    }

    #[test]
    fn declaration_steps_up_through_heavy_path_loss() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        assert!(f.run(&mut p, &m, 100_000, 0.4, 3));
        assert_eq!(m.target(f.at), 200_000);
        // Brutal gets 1.25 x 60 % = 75 % of the declaration through 40 % path loss.
        let mut q = f.probe(&m);
        assert!(f.run(&mut q, &m, 150_000, 0.4, 3));
        assert_eq!(m.target(f.at), 400_000);
    }

    #[test]
    fn heavy_random_loss_settles() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        f.run(&mut p, &m, 2_000_000, 0.05, 3);
        // Declared 4 MB/s; the path carries 2 MB/s and Brutal gets 45 % of the declaration through.
        let mut q = f.probe(&m);
        assert!(!f.run(&mut q, &m, 1_800_000, 0.5, 20));
        // The remembered 2 MB/s only decays (a half-life of ten minutes) and is not lowered.
        let target = m.target(f.at);
        assert!((3_800_000..=4_000_000).contains(&target), "{target}");
    }

    #[test]
    fn shrunken_path_lowers_the_declaration() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        f.run(&mut p, &m, 5_000_000, 0.05, 3);
        let mut q = f.probe(&m);
        assert!(f.run(&mut q, &m, 1_000_000, 0.8, 10));
        assert_eq!(m.target(f.at), 2_000_000);
    }

    #[test]
    fn lossy_verdict_expires() {
        let m = RateMemory::default();
        let mut f = Feed::new();
        let mut p = f.probe(&m);
        f.run(&mut p, &m, 1_000_000, 0.05, 3);
        let mut q = f.probe(&m);
        assert!(!f.run(&mut q, &m, 1_000_000, 0.5, 60));
        f.at += AUTO_MIN_HOLD;
        assert_eq!(m.target(f.at), 0);
        assert!(f.run(&mut q, &m, 1_000_000, 0.5, 1));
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
