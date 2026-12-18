use std::sync::Arc;
use std::time::Duration;

use concord_common::Address;
use concord_config::proxy::{BudOpts, CommonOpts};

use super::congestion::{CongestionControl, is_configurable_rate};
use super::crypto::{Deployment, ServerPublicKey, UserKey, dh, random_array};
use super::h3;
use super::hop::{
    DEFAULT_HOP_INTERVAL_MAX, DEFAULT_HOP_INTERVAL_MIN, DEFAULT_SILENCE, HopConfig, PortSet,
};
use super::packet::BudCipher;
use super::wire::{DEFAULT_FLOW_TABLE_SIZE, FEATURE_UDP, Hello, MAX_PADDING, QuicPolicy};
use crate::ctx::{BuildCtx, BuildError};
use crate::node::join_host_port;
use crate::util::parse_bps;

pub(crate) const DEFAULT_ACK_THRESHOLD: u32 = 10;
pub(crate) const DEFAULT_HANDSHAKE_TIMEOUT: u64 = 10;
pub(crate) const MIN_HOP_INTERVAL_SECS: u64 = 5;

#[derive(Clone)]
pub(crate) enum Appearance {
    Stealth {
        cipher: BudCipher,
        deployment: Deployment,
        hop: Option<HopConfig>,
    },
    H3 {
        tls: Arc<rustls::ClientConfig>,
        sni: String,
        authority: String,
        auth_path: String,
    },
}

pub(crate) struct BudConfig {
    pub(crate) server: Address,
    pub(crate) server_public: ServerPublicKey,
    pub(crate) user_key: UserKey,
    pub(crate) appearance: Appearance,
    pub(crate) congestion: CongestionControl,
    pub(crate) up_rate: u64,
    pub(crate) down_rate: u64,
    /// No receive rate configured (or `auto`): each tunnel declares what [`RateMemory`]
    /// learned of the path.
    ///
    /// [`RateMemory`]: super::rate::RateMemory
    pub(crate) auto_down: bool,
    pub(crate) quic_override: Option<QuicPolicy>,
    pub(crate) padding: u16,
    pub(crate) ack_threshold: u32,
    pub(crate) recv_window: u64,
    pub(crate) recv_window_conn: u64,
    pub(crate) handshake_timeout: Duration,
    pub(crate) fast_open: bool,
    pub(crate) zero_rtt: bool,
    pub(crate) udp: bool,
}

impl BudConfig {
    pub(crate) fn from_opts(
        opts: &BudOpts,
        common: &CommonOpts,
        ctx: &BuildCtx,
    ) -> Result<Self, BuildError> {
        let server_public = ServerPublicKey::from_base64(opts.server_key.trim())
            .map_err(|e| BuildError::invalid(format!("bud server-key: {e}")))?;
        let probe: [u8; 32] =
            random_array().map_err(|e| BuildError::invalid(format!("bud rng: {e}")))?;
        if dh(&probe, server_public.as_bytes()).is_none() {
            return Err(BuildError::invalid("bud server-key is a low-order point"));
        }

        let user_key = if !opts.user_key.trim().is_empty() {
            UserKey::from_base64(opts.user_key.trim())
        } else {
            UserKey::from_secret(&opts.user_secret)
        }
        .map_err(|e| BuildError::invalid(format!("bud credentials: {e}")))?;

        let appearance = build_appearance(opts, &server_public, ctx)?;
        let zero_rtt = match &appearance {
            Appearance::Stealth { .. } => opts.zero_rtt.unwrap_or(true),
            Appearance::H3 { .. } => false,
        };
        let congestion = CongestionControl::parse(&opts.congestion_controller);
        let up_rate = parse_declared_rate(&opts.up, "up", congestion == CongestionControl::Brutal)?;
        let auto_down =
            opts.down.trim().is_empty() || opts.down.trim().eq_ignore_ascii_case("auto");
        let down_rate = if auto_down {
            0
        } else {
            parse_declared_rate(&opts.down, "down", false)?
        };
        let quic_override = QuicPolicy::from_opt(&opts.quic);
        let ack_threshold = if opts.ack_threshold == 0 {
            DEFAULT_ACK_THRESHOLD
        } else {
            opts.ack_threshold
        };
        let handshake_timeout = Duration::from_secs(if opts.handshake_timeout == 0 {
            DEFAULT_HANDSHAKE_TIMEOUT
        } else {
            opts.handshake_timeout
        });

        Ok(Self {
            server: Address::new(opts.server.trim(), opts.port),
            server_public,
            user_key,
            appearance,
            congestion,
            up_rate,
            down_rate,
            auto_down,
            quic_override,
            padding: opts.padding.min(MAX_PADDING),
            ack_threshold,
            recv_window: opts.recv_window,
            recv_window_conn: opts.recv_window_conn,
            handshake_timeout,
            fast_open: opts.fast_open,
            zero_rtt,
            udp: common.udp && opts.udp,
        })
    }

    /// The hello of a tunnel that declares `down_rate` (bytes per second, 0 = unknown).
    pub(crate) fn hello_payload(&self, down_rate: u64) -> Result<Vec<u8>, BuildError> {
        Hello {
            down_rate,
            features: if self.udp { FEATURE_UDP } else { 0 },
            flow_table_size: DEFAULT_FLOW_TABLE_SIZE,
        }
        .encode()
        .map_err(|e| BuildError::invalid(format!("bud hello: {e}")))
    }

    pub(crate) fn is_h3(&self) -> bool {
        matches!(self.appearance, Appearance::H3 { .. })
    }
}

fn parse_declared_rate(raw: &str, name: &str, required: bool) -> Result<u64, BuildError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        if required {
            return Err(BuildError::invalid(format!(
                "bud '{name}' rate is required for brutal"
            )));
        }
        return Ok(0);
    }
    let bps = parse_bps(trimmed);
    if !is_configurable_rate(bps) {
        return Err(BuildError::invalid(format!(
            "bud '{name}' rate {trimmed:?} is outside supported bounds"
        )));
    }
    Ok(bps)
}

fn parse_hop_secs(text: &str) -> Option<u64> {
    let clean = text.trim().strip_suffix('s').unwrap_or(text.trim());
    clean.parse::<u64>().ok()
}

fn parse_hop_interval(raw: &str) -> Result<Option<(Duration, Duration)>, BuildError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Some((DEFAULT_HOP_INTERVAL_MIN, DEFAULT_HOP_INTERVAL_MAX)));
    }
    if let Some((a_raw, b_raw)) = trimmed.split_once('-') {
        let low = parse_hop_secs(a_raw)
            .ok_or_else(|| BuildError::invalid("bud hop-interval lower bound is invalid"))?;
        let high = parse_hop_secs(b_raw)
            .ok_or_else(|| BuildError::invalid("bud hop-interval upper bound is invalid"))?;
        if low < MIN_HOP_INTERVAL_SECS || low > high {
            return Err(BuildError::invalid(
                "bud hop-interval range must satisfy 5 <= min <= max",
            ));
        }
        return Ok(Some((Duration::from_secs(low), Duration::from_secs(high))));
    }
    let secs = parse_hop_secs(trimmed)
        .ok_or_else(|| BuildError::invalid("bud hop-interval must be seconds or min-max"))?;
    if secs == 0 {
        return Ok(None);
    }
    if secs < MIN_HOP_INTERVAL_SECS {
        return Err(BuildError::invalid(
            "bud hop-interval must be 0 or at least 5 seconds",
        ));
    }
    let low = Duration::from_millis(secs.saturating_mul(800));
    let high = Duration::from_millis(secs.saturating_mul(1200));
    Ok(Some((low, high)))
}

fn build_appearance(
    opts: &BudOpts,
    server_public: &ServerPublicKey,
    ctx: &BuildCtx,
) -> Result<Appearance, BuildError> {
    match opts.appearance.trim().to_ascii_lowercase().as_str() {
        "h3" => {
            h3::validate_auth_path(&opts.auth_path)?;
            let tls = h3::build_h3_tls_config(opts, ctx)?;
            let sni = if opts.sni.trim().is_empty() {
                opts.server.trim().to_owned()
            } else {
                opts.sni.trim().to_owned()
            };
            let authority = if opts.port == 443 {
                sni.clone()
            } else {
                join_host_port(&sni, opts.port)
            };
            Ok(Appearance::H3 {
                tls,
                sni,
                authority,
                auth_path: opts.auth_path.trim().to_owned(),
            })
        }
        "" | "stealth" => {
            let ports_raw = opts.ports.trim();
            let hop = if ports_raw.is_empty() {
                None
            } else {
                let ports = PortSet::parse(ports_raw)
                    .map_err(|e| BuildError::invalid(format!("bud ports: {e}")))?;
                let interval = parse_hop_interval(&opts.hop_interval)?;
                let silence = match opts.hop_silence {
                    None => Some(DEFAULT_SILENCE),
                    Some(0) => None,
                    Some(s) => Some(Duration::from_secs(s)),
                };
                if ports.len() > 1 || (ports.len() == 1 && ports.nth(0) != opts.port) {
                    let mut cfg = HopConfig::new(ports);
                    cfg.interval = interval;
                    cfg.silence = silence;
                    Some(cfg)
                } else {
                    None
                }
            };
            Ok(Appearance::Stealth {
                cipher: BudCipher::parse(&opts.cipher),
                deployment: Deployment::new(server_public),
                hop,
            })
        }
        other => Err(BuildError::invalid(format!(
            "bud unknown appearance {other:?}"
        ))),
    }
}
