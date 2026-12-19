use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use concord_common::sync::lock;
use concord_common::{Address, DialCx, SockOpts, Tasks};
use concord_quic::{SessionSocket, TrackedRuntime, close_on_stop, io_error, transport_config};
use quinn::Runtime as _;
use quinn::crypto::rustls::QuicClientConfig;
use tokio::sync::{Notify, mpsc};

use super::config::{Appearance, BudConfig};
use super::congestion::{
    BrutalFactory, BrutalHandle, ClosePass, CongestionControl, MAX_SERVER_DECLARED_RATE,
    MIN_BRUTAL_RATE, WrappedFactory, bbr_factory, cubic_factory,
};
use super::crypto::{BUD_VERSION, Deployment, random_array};
use super::h3::{self, Control as H3Control};
use super::hop::{HOP_PROBE_BURST, HOP_PROBE_INTERVAL, Hop, HopMemory, HopShared, random_below};
use super::mask::{ClientOutcome, INITIAL_DCID_LEN, Mask};
use super::packet::BudCipher;
use super::rate::{RateMemory, RateProbe};
use super::session::{ClientCrypto, ResetKey, ZeroCidGenerator, unix_seconds};
use super::socket::BudUdpSocket;
use super::stream::StreamActivity;
use super::udp::{DatagramBudget, Mux, UdpCounters};
use super::udp_session::UdpTunnelState;
use super::wire::{DEFAULT_FLOW_TABLE_SIZE, LossGate, QuicPolicy, Settings, probe_datagram};
use crate::node::Egress;

const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const KEEP_ALIVE_MIN: Duration = Duration::from_secs(15);
const KEEP_ALIVE_RANGE_MS: u32 = 10_001;
const INITIAL_RTT: Duration = Duration::from_millis(100);
const MAX_BIDI_STREAMS: u32 = 1024;
const H3_UNI_STREAMS: u32 = 16;
const DEFAULT_STREAM_WINDOW: u64 = 16 << 20;
const DEFAULT_CONN_WINDOW: u64 = 128 << 20;
const DECLARED_RATE_STREAM_WINDOW: u64 = 8 << 20;
const DECLARED_RATE_CONN_WINDOW: u64 = 20 << 20;
/// How long a declared tunnel's stream window lasts at the declared rate: on a path losing
/// packets at random the window holds what arrived past its oldest hole until that hole is
/// repaired, so a fixed window caps the rate at window / repair time.
const DECLARED_WINDOW_TIME: Duration = Duration::from_secs(1);
/// The server's send window (rose-bud `src/config.rs:165`): a larger receive window is never filled.
const MAX_DECLARED_STREAM_WINDOW: u64 = 64 << 20;
const SEND_WINDOW: u64 = 64 << 20;
const DATAGRAM_RECV_BUF: usize = 1_250_000;
const DATAGRAM_SEND_BUF: usize = 1 << 20;
const INITIAL_MTU: u16 = 1232;
const WATCHDOG_DEAD_TIMEOUT: Duration = Duration::from_secs(15);
const MAINT_HOP_TICK: Duration = Duration::from_millis(100);
const MAINT_IDLE_TICK: Duration = Duration::from_secs(1);
const LOSS_FAST_TICK: Duration = Duration::from_millis(250);
const LOSS_GATE_INTERVAL: Duration = Duration::from_secs(1);
const UDP_FLOW_IDLE: Duration = Duration::from_secs(60);

pub(crate) type SessionMap = Arc<Mutex<HashMap<u64, mpsc::Sender<(Bytes, Address)>>>>;

pub(crate) struct BudTunnel {
    endpoint: quinn::Endpoint,
    pub(crate) conn: quinn::Connection,
    pub(crate) outcome: Arc<ClientOutcome>,
    pub(crate) ready_notify: Arc<Notify>,
    pub(crate) activity: Arc<StreamActivity>,
    close_pass: Arc<ClosePass>,
    closed: Arc<AtomicBool>,
    /// Set when the learned receive rate moved away from what this tunnel declared: new
    /// streams get a fresh tunnel, the ones here run to their end.
    retired: AtomicBool,
    pub(crate) udp: Arc<UdpTunnelState>,
    pub(crate) sessions: SessionMap,
    quic_policy: Arc<AtomicU8>,
    brutal: Option<BrutalHandle>,
    max_up_rate: u64,
    quic_override: Option<QuicPolicy>,
    _h3_control: Option<H3Control>,
}

impl BudTunnel {
    pub(crate) fn is_usable(&self) -> bool {
        self.conn.close_reason().is_none()
            && !self.closed.load(Ordering::Acquire)
            && !self.retired.load(Ordering::Acquire)
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.close_pass.open();
        self.conn.close(quinn::VarInt::from_u32(0), b"closed");
        self.endpoint.close(quinn::VarInt::from_u32(0), b"closed");
    }

    pub(crate) fn apply_raw_settings(&self, raw: &[u8]) {
        let settings = Settings::decode(raw);
        self.udp.udp_enabled.store(settings.udp, Ordering::Release);
        lock(&self.udp.mux).set_peer_table(settings.flow_table_size);
        let effective = self.quic_override.unwrap_or(settings.quic);
        self.quic_policy
            .store(policy_to_u8(effective), Ordering::Release);
        self.udp
            .block_quic
            .store(effective == QuicPolicy::Block, Ordering::Release);
        if let Some(handle) = &self.brutal
            && settings.recv_rate > 0
        {
            let capped = settings.recv_rate.min(MAX_SERVER_DECLARED_RATE);
            if capped >= MIN_BRUTAL_RATE {
                let target = if self.max_up_rate > 0 {
                    self.max_up_rate.min(capped)
                } else {
                    capped
                };
                handle.set_rate(target);
            }
        }
    }
}

impl Drop for BudTunnel {
    fn drop(&mut self) {
        self.close();
    }
}

fn policy_to_u8(policy: QuicPolicy) -> u8 {
    match policy {
        QuicPolicy::Auto => 0,
        QuicPolicy::Block => 1,
        QuicPolicy::Tunnel => 2,
    }
}

/// Stream and connection receive windows for a tunnel declaring `declared` B/s: what the rate
/// delivers in [`DECLARED_WINDOW_TIME`], never below rose-bud's fixed windows, with its 5:2
/// ratio of connection to stream window.
fn declared_windows(declared: u64) -> (u64, u64) {
    let span = u128::from(declared) * DECLARED_WINDOW_TIME.as_millis() / 1000;
    let stream = u64::try_from(span)
        .unwrap_or(u64::MAX)
        .clamp(DECLARED_RATE_STREAM_WINDOW, MAX_DECLARED_STREAM_WINDOW);
    let conn = stream.saturating_mul(DECLARED_RATE_CONN_WINDOW) / DECLARED_RATE_STREAM_WINDOW;
    (stream, conn)
}

pub(crate) struct Connector<'a> {
    pub(crate) config: &'a BudConfig,
    pub(crate) egress: &'a Egress,
    pub(crate) tasks: &'a Tasks,
    pub(crate) hop_memory: &'a Arc<HopMemory>,
    pub(crate) rate_memory: &'a Arc<RateMemory>,
}

impl<'a> Connector<'a> {
    fn build_transport(
        &self,
        hop_shared: Option<&Arc<HopShared>>,
        close_pass: &Arc<ClosePass>,
        declared: u64,
    ) -> (Arc<quinn::TransportConfig>, Option<BrutalHandle>) {
        let mut cfg = transport_config();
        let keep_alive =
            KEEP_ALIVE_MIN + Duration::from_millis(u64::from(random_below(KEEP_ALIVE_RANGE_MS)));
        let (default_stream, default_conn) = if declared > 0 {
            declared_windows(declared)
        } else {
            (DEFAULT_STREAM_WINDOW, DEFAULT_CONN_WINDOW)
        };
        let stream_win = if self.config.recv_window > 0 {
            self.config.recv_window
        } else {
            default_stream
        };
        let conn_win = if self.config.recv_window_conn > 0 {
            self.config.recv_window_conn
        } else {
            default_conn
        };
        let uni_streams = if self.config.is_h3() {
            H3_UNI_STREAMS
        } else {
            0
        };

        cfg.max_idle_timeout(quinn::IdleTimeout::try_from(MAX_IDLE_TIMEOUT).ok())
            .keep_alive_interval(Some(keep_alive))
            .initial_rtt(INITIAL_RTT)
            .max_concurrent_bidi_streams(quinn::VarInt::from_u32(MAX_BIDI_STREAMS))
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(uni_streams))
            .stream_receive_window(
                quinn::VarInt::from_u64(stream_win).unwrap_or(quinn::VarInt::MAX),
            )
            .receive_window(quinn::VarInt::from_u64(conn_win).unwrap_or(quinn::VarInt::MAX))
            .send_window(SEND_WINDOW)
            .datagram_receive_buffer_size(Some(DATAGRAM_RECV_BUF))
            .datagram_send_buffer_size(DATAGRAM_SEND_BUF)
            .initial_mtu(INITIAL_MTU);

        let mut ack = quinn::AckFrequencyConfig::default();
        ack.ack_eliciting_threshold(quinn::VarInt::from_u32(
            self.config.ack_threshold.saturating_sub(1),
        ));
        cfg.ack_frequency_config(Some(ack));

        let (cc_factory, brutal_handle) = match self.config.congestion {
            CongestionControl::Bbr => (bbr_factory(INITIAL_MTU), None),
            CongestionControl::Cubic => (cubic_factory(), None),
            CongestionControl::Brutal => {
                cfg.enable_segmentation_offload(false);
                let bf = BrutalFactory::new(self.config.up_rate.max(MIN_BRUTAL_RATE));
                let handle = bf.handle();
                (
                    bf as Arc<dyn quinn::congestion::ControllerFactory + Send + Sync>,
                    Some(handle),
                )
            }
        };
        cfg.congestion_controller_factory(WrappedFactory::new(
            cc_factory,
            hop_shared.cloned(),
            close_pass.clone(),
        ));
        (Arc::new(cfg), brutal_handle)
    }

    async fn bind_inner_socket(
        &self,
        cx: &DialCx<'_>,
        remote: SocketAddr,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        if let Some(carrier) = self.egress.carrier(cx, remote).await? {
            return Ok(SessionSocket::new(carrier, remote, self.tasks));
        }
        let opts = SockOpts {
            tunnel_udp_buffers: true,
            ..self.egress.sock_opts(cx.env)
        };
        let sock = cx.env.sockets.bind_udp(remote.ip(), &opts)?;
        quinn::TokioRuntime.wrap_udp_socket(sock.into_std()?)
    }

    pub(crate) async fn connect_addr(
        &self,
        cx: &DialCx<'_>,
        remote: SocketAddr,
    ) -> io::Result<Arc<BudTunnel>> {
        let declared = if self.config.auto_down {
            self.rate_memory.declare()
        } else {
            self.config.down_rate
        };
        let hello = self
            .config
            .hello_payload(declared)
            .map_err(io::Error::other)?;
        let inner = self.bind_inner_socket(cx, remote).await?;
        let outcome = Arc::new(ClientOutcome::default());
        let closed = Arc::new(AtomicBool::new(false));
        let close_pass = Arc::new(ClosePass::default());
        let ready_notify = Arc::new(Notify::new());
        let activity = Arc::new(StreamActivity::default());

        match &self.config.appearance {
            Appearance::Stealth {
                cipher,
                deployment,
                hop,
            } => {
                let hop_obj = hop.as_ref().map(|cfg| {
                    Hop::new(
                        remote,
                        cfg.clone(),
                        outcome.clone(),
                        self.hop_memory.clone(),
                        Instant::now(),
                        &mut random_below,
                    )
                });
                let hop_shared = hop_obj.as_ref().map(|h| h.shared().clone());
                let (transport, brutal) =
                    self.build_transport(hop_shared.as_ref(), &close_pass, declared);
                let socket = BudUdpSocket::stealth(
                    inner,
                    remote,
                    Mask::new(deployment.mask_key()),
                    outcome.clone(),
                    closed.clone(),
                    hop_obj,
                    self.tasks,
                );
                self.finish_stealth(
                    remote,
                    socket,
                    transport,
                    *cipher,
                    deployment.clone(),
                    hello,
                    outcome,
                    ready_notify,
                    activity,
                    close_pass,
                    closed,
                    hop_shared,
                    brutal,
                    declared,
                )
                .await
            }
            Appearance::H3 {
                tls,
                sni,
                authority,
                auth_path,
            } => {
                let (transport, brutal) = self.build_transport(None, &close_pass, declared);
                let socket = BudUdpSocket::h3_ecn_stripped(inner, remote);
                self.finish_h3(
                    remote,
                    socket,
                    transport,
                    tls.clone(),
                    sni,
                    authority,
                    auth_path,
                    &hello,
                    outcome,
                    ready_notify,
                    activity,
                    close_pass,
                    closed,
                    brutal,
                    declared,
                )
                .await
            }
        }
    }

    #[expect(clippy::too_many_arguments, reason = "keeps stealth setup flat")]
    async fn finish_stealth(
        &self,
        remote: SocketAddr,
        socket: Arc<BudUdpSocket>,
        transport: Arc<quinn::TransportConfig>,
        cipher: BudCipher,
        deployment: Deployment,
        hello: Vec<u8>,
        outcome: Arc<ClientOutcome>,
        ready_notify: Arc<Notify>,
        activity: Arc<StreamActivity>,
        close_pass: Arc<ClosePass>,
        closed: Arc<AtomicBool>,
        hop_shared: Option<Arc<HopShared>>,
        brutal: Option<BrutalHandle>,
        declared: u64,
    ) -> io::Result<Arc<BudTunnel>> {
        let mut endpoint_config = quinn::EndpointConfig::new(Arc::new(ResetKey::random()));
        endpoint_config
            .supported_versions(vec![BUD_VERSION])
            .grease_quic_bit(false)
            .cid_generator(|| Box::new(ZeroCidGenerator));

        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            socket,
            Arc::new(TrackedRuntime(self.tasks.clone())),
        )?;
        let ts = unix_seconds(SystemTime::now())
            .ok_or_else(|| io::Error::other("system clock before epoch"))?;
        let crypto = ClientCrypto {
            server_public: self.config.server_public,
            deployment,
            user_key: self.config.user_key.clone(),
            cipher,
            client_hello: hello,
            timestamp: ts,
            outcome: outcome.clone(),
            hop: hop_shared.clone(),
        };
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(crypto));
        client_cfg
            .version(BUD_VERSION)
            .transport_config(transport)
            .initial_dst_cid_provider(Arc::new(|| {
                let dcid: [u8; INITIAL_DCID_LEN] = random_array().unwrap_or([0; INITIAL_DCID_LEN]);
                quinn_proto::ConnectionId::new(&dcid)
            }))
            .token_store(Arc::new(quinn::NoneTokenStore));

        let connecting = endpoint
            .connect_with(client_cfg, remote, "bud")
            .map_err(io_error)?;
        let (conn, early_wait) = if self.config.zero_rtt {
            match connecting.into_0rtt() {
                Ok((conn, zero_rtt_accepted)) => (conn, Some(zero_rtt_accepted)),
                Err(connecting) => {
                    let conn = tokio::time::timeout(self.config.handshake_timeout, connecting)
                        .await
                        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
                        .map_err(io_error)?;
                    let _ = outcome.zero_rtt.set(false);
                    (conn, None)
                }
            }
        } else {
            let conn = tokio::time::timeout(self.config.handshake_timeout, connecting)
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
                .map_err(io_error)?;
            let _ = outcome.zero_rtt.set(false);
            (conn, None)
        };

        let tunnel = self.register_tunnel(
            endpoint,
            conn,
            outcome,
            ready_notify,
            activity,
            close_pass,
            closed,
            hop_shared,
            brutal,
            None,
            declared,
        );
        if let Some(wait_rx) = early_wait {
            let t_bg = tunnel.clone();
            let timeout = self.config.handshake_timeout;
            self.tasks.spawn(async move {
                match tokio::time::timeout(timeout, wait_rx).await {
                    Ok(accepted) => {
                        let _ = t_bg.outcome.zero_rtt.set(accepted);
                        if let Some(raw) = t_bg.outcome.settings.get() {
                            t_bg.apply_raw_settings(raw);
                        }
                        t_bg.ready_notify.notify_waiters();
                    }
                    Err(_) => {
                        let _ = t_bg.outcome.zero_rtt.set(false);
                        t_bg.ready_notify.notify_waiters();
                        t_bg.close();
                    }
                }
            });
        } else if let Some(raw) = tunnel.outcome.settings.get() {
            tunnel.apply_raw_settings(raw);
            tunnel.ready_notify.notify_waiters();
        }
        Ok(tunnel)
    }

    #[expect(clippy::too_many_arguments, reason = "keeps h3 setup flat")]
    async fn finish_h3(
        &self,
        remote: SocketAddr,
        socket: Arc<BudUdpSocket>,
        transport: Arc<quinn::TransportConfig>,
        tls: Arc<rustls::ClientConfig>,
        sni: &str,
        authority: &str,
        auth_path: &str,
        hello: &[u8],
        outcome: Arc<ClientOutcome>,
        ready_notify: Arc<Notify>,
        activity: Arc<StreamActivity>,
        close_pass: Arc<ClosePass>,
        closed: Arc<AtomicBool>,
        brutal: Option<BrutalHandle>,
        declared: u64,
    ) -> io::Result<Arc<BudTunnel>> {
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(TrackedRuntime(self.tasks.clone())),
        )?;
        let quic_tls = QuicClientConfig::try_from(tls).map_err(io_error)?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_tls));
        client_cfg.transport_config(transport);

        let conn = tokio::time::timeout(
            self.config.handshake_timeout,
            endpoint
                .connect_with(client_cfg, remote, sni)
                .map_err(io_error)?,
        )
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
        .map_err(io_error)?;

        let h3_ctrl = h3::start_streams(&conn, self.tasks);
        let raw_settings = tokio::time::timeout(
            self.config.handshake_timeout,
            h3::authenticate(
                &conn,
                &self.config.server_public,
                &self.config.user_key,
                authority,
                auth_path,
                hello,
            ),
        )
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
        .map_err(io::Error::from)?;

        let _ = outcome.zero_rtt.set(false);
        let _ = outcome.settings.set(raw_settings.clone());
        outcome.peer_finished.store(true, Ordering::Release);
        let tunnel = self.register_tunnel(
            endpoint,
            conn,
            outcome,
            ready_notify,
            activity,
            close_pass,
            closed,
            None,
            brutal,
            Some(h3_ctrl),
            declared,
        );
        tunnel.apply_raw_settings(&raw_settings);
        tunnel.ready_notify.notify_waiters();
        Ok(tunnel)
    }

    #[expect(clippy::too_many_arguments, reason = "tunnel initialization helper")]
    fn register_tunnel(
        &self,
        endpoint: quinn::Endpoint,
        conn: quinn::Connection,
        outcome: Arc<ClientOutcome>,
        ready_notify: Arc<Notify>,
        activity: Arc<StreamActivity>,
        close_pass: Arc<ClosePass>,
        closed: Arc<AtomicBool>,
        hop_shared: Option<Arc<HopShared>>,
        brutal: Option<BrutalHandle>,
        h3_control: Option<H3Control>,
        declared: u64,
    ) -> Arc<BudTunnel> {
        close_on_stop(self.tasks, conn.clone());
        let counters = Arc::new(UdpCounters::default());
        let mux = Mux::new(
            DEFAULT_FLOW_TABLE_SIZE,
            DEFAULT_FLOW_TABLE_SIZE,
            counters.clone(),
        );
        let initial_policy = self.config.quic_override.unwrap_or(QuicPolicy::Auto);
        let block_quic = Arc::new(AtomicBool::new(initial_policy == QuicPolicy::Block));
        let quic_policy = Arc::new(AtomicU8::new(policy_to_u8(initial_policy)));
        let udp = Arc::new(UdpTunnelState {
            conn: conn.clone(),
            mux: Mutex::new(mux),
            budget: DatagramBudget::measure(&conn),
            block_quic,
            udp_enabled: AtomicBool::new(self.config.udp),
            counters,
        });
        let sessions = Arc::new(Mutex::new(HashMap::new()));
        let tunnel = Arc::new(BudTunnel {
            endpoint,
            conn,
            outcome,
            ready_notify,
            activity,
            close_pass,
            closed,
            retired: AtomicBool::new(false),
            udp,
            sessions,
            quic_policy,
            brutal,
            max_up_rate: self.config.up_rate,
            quic_override: self.config.quic_override,
            _h3_control: h3_control,
        });
        spawn_datagram_reader(self.tasks, &tunnel);
        let learn = self.config.auto_down.then(|| {
            (
                self.rate_memory.clone(),
                RateProbe::new(declared, Instant::now(), &tunnel.conn.stats()),
            )
        });
        spawn_maintenance(self.tasks, &tunnel, hop_shared, learn);
        tunnel
    }
}

fn spawn_datagram_reader(tasks: &Tasks, tunnel: &Arc<BudTunnel>) {
    let weak = Arc::downgrade(tunnel);
    tasks.spawn(async move {
        let mut replies = Vec::new();
        loop {
            let conn = {
                let Some(t) = weak.upgrade() else {
                    break;
                };
                t.conn.clone()
            };
            let Ok(dg) = conn.read_datagram().await else {
                break;
            };
            let Some(t) = weak.upgrade() else {
                break;
            };
            let recv = {
                let mut mux = lock(&t.udp.mux);
                mux.receive(dg, Instant::now(), &mut replies)
            };
            for reply in replies.drain(..) {
                let _ = t.conn.send_datagram(reply);
            }
            if let Some(pkt) = recv {
                let sender = lock(&t.sessions).get(&pkt.session).cloned();
                if let Some(tx) = sender {
                    let _ = tx.try_send((pkt.payload, pkt.dest));
                }
            }
        }
    });
}

struct HopProbeState {
    prev_gen: u64,
    ack_base: u64,
    active: bool,
    probes_sent: u64,
    probe_at: Option<Instant>,
}

impl HopProbeState {
    fn new(hop_shared: Option<&Arc<HopShared>>) -> Self {
        Self {
            prev_gen: hop_shared.map_or(0, |h| h.generation()),
            ack_base: 0,
            active: false,
            probes_sent: 0,
            probe_at: None,
        }
    }

    fn tick(&mut self, conn: &quinn::Connection, hop: &HopShared, now: Instant) {
        let cur_gen = hop.generation();
        if cur_gen != self.prev_gen {
            self.prev_gen = cur_gen;
            self.ack_base = hop.acked_count();
            self.active = true;
            self.probes_sent = 1;
            self.probe_at = Some(now);
            hop.grant_probe_budget();
            let _ = conn.send_datagram(probe_datagram());
        } else if self.active {
            if hop.acked_count() != self.ack_base {
                self.active = false;
            } else if let Some(at) = self.probe_at
                && now.saturating_duration_since(at) >= HOP_PROBE_INTERVAL
            {
                if self.probes_sent >= HOP_PROBE_BURST {
                    hop.ask_leave(cur_gen);
                    self.active = false;
                } else {
                    self.probes_sent += 1;
                    self.probe_at = Some(now);
                    hop.grant_probe_budget();
                    let _ = conn.send_datagram(probe_datagram());
                }
            }
        }
    }
}

fn spawn_maintenance(
    tasks: &Tasks,
    tunnel: &Arc<BudTunnel>,
    hop_shared: Option<Arc<HopShared>>,
    mut learn: Option<(Arc<RateMemory>, RateProbe)>,
) {
    let weak = Arc::downgrade(tunnel);
    let fast_loss_only =
        hop_shared.is_none() && learn.as_ref().is_some_and(|(_, p)| p.is_probing_loss());
    let tick = if hop_shared.is_some() {
        MAINT_HOP_TICK
    } else if fast_loss_only {
        LOSS_FAST_TICK
    } else {
        MAINT_IDLE_TICK
    };
    tasks.spawn(async move {
        let mut ticker = tokio::time::interval(tick);
        let mut fast_loss_tick = fast_loss_only;
        let mut last_loss_check = Instant::now();
        let mut last_1s = Instant::now();
        let mut last_tx_dg = 0u64;
        let mut last_rx_dg = 0u64;
        let mut last_fs = 0u64;
        let mut last_fr = 0u64;
        let mut unanswered_since: Option<Instant> = None;
        let mut prev_sent_pkts = 0u64;
        let mut prev_lost_pkts = 0u64;
        let mut loss_gate = LossGate::new();
        let mut hop_probes = HopProbeState::new(hop_shared.as_ref());

        loop {
            ticker.tick().await;
            let Some(t) = weak.upgrade() else {
                break;
            };
            if t.conn.close_reason().is_some() || t.closed.load(Ordering::Acquire) {
                t.closed.store(true, Ordering::Release);
                break;
            }
            let now = Instant::now();
            if let Some(hop) = &hop_shared {
                hop_probes.tick(&t.conn, hop, now);
            }
            if let Some((memory, probe)) = learn.as_mut()
                && probe.is_probing_loss()
                && now.saturating_duration_since(last_loss_check) >= LOSS_FAST_TICK
            {
                last_loss_check = now;
                let stats = t.conn.stats();
                if probe.sample_loss(memory, now, &stats) {
                    tracing::debug!(
                        "bud: downlink loss detected, declaring {} B/s, retiring tunnel",
                        memory.declare()
                    );
                    t.retired.store(true, Ordering::Release);
                    learn = None;
                    if fast_loss_tick {
                        ticker = tokio::time::interval(MAINT_IDLE_TICK);
                        fast_loss_tick = false;
                    }
                }
            }
            if now.saturating_duration_since(last_1s) >= LOSS_GATE_INTERVAL {
                last_1s = now;
                let stats = t.conn.stats();
                let fs = t.activity.frames_sent.load(Ordering::Relaxed);
                let fr = t.activity.frames_received.load(Ordering::Relaxed);
                if stats.udp_rx.datagrams > last_rx_dg || fr > last_fr {
                    last_rx_dg = stats.udp_rx.datagrams;
                    last_fr = fr;
                    last_tx_dg = stats.udp_tx.datagrams;
                    last_fs = fs;
                    unanswered_since = None;
                } else if stats.udp_tx.datagrams > last_tx_dg || fs > last_fs {
                    last_tx_dg = stats.udp_tx.datagrams;
                    last_fs = fs;
                    unanswered_since.get_or_insert(now);
                }
                if unanswered_since.is_some_and(|since| {
                    now.saturating_duration_since(since) >= WATCHDOG_DEAD_TIMEOUT
                }) {
                    t.close();
                    break;
                }
                let d_sent = stats.path.sent_packets.saturating_sub(prev_sent_pkts);
                let d_lost = stats.path.lost_packets.saturating_sub(prev_lost_pkts);
                prev_sent_pkts = stats.path.sent_packets;
                prev_lost_pkts = stats.path.lost_packets;
                if t.quic_policy.load(Ordering::Acquire) == 0 {
                    let block = loss_gate.update(d_sent, d_lost, now);
                    t.udp.block_quic.store(block, Ordering::Release);
                }
                lock(&t.udp.mux).sweep(now, UDP_FLOW_IDLE);
                if let Some((memory, probe)) = learn.as_mut()
                    && probe.sample(memory, now, &stats)
                {
                    tracing::debug!(
                        "bud: receive rate to declare now {} B/s, retiring tunnel",
                        memory.declare()
                    );
                    t.retired.store(true, Ordering::Release);
                    // Nothing more to learn here: what it carries now is its own business.
                    learn = None;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_windows_scale_with_the_rate() {
        // Slow declarations keep rose-bud's fixed windows.
        assert_eq!(
            declared_windows(MIN_BRUTAL_RATE),
            (DECLARED_RATE_STREAM_WINDOW, DECLARED_RATE_CONN_WINDOW)
        );
        // 40 MB/s holds a second of data, the connection 5/2 of it.
        assert_eq!(declared_windows(40_000_000), (40_000_000, 100_000_000));
        // The fastest declaration is capped.
        let (stream, conn) = declared_windows(MAX_SERVER_DECLARED_RATE);
        assert_eq!(stream, MAX_DECLARED_STREAM_WINDOW);
        assert_eq!(conn, MAX_DECLARED_STREAM_WINDOW / 2 * 5);
    }
}
