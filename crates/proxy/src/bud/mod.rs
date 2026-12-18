mod client;
mod config;
mod congestion;
mod crypto;
mod h3;
mod h3_codec;
mod hop;
mod mask;
mod packet;
mod rate;
mod session;
mod socket;
mod stream;
mod udp;
mod udp_session;
mod wire;

#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use concord_common::sync::lock;
use concord_common::{
    Address, BoxStream, DialCx, Initiator, Outbound, OutboundInfo, OutboundKind, PacketSession,
    Tasks,
};
use concord_config::proxy::{BudOpts, ProxyDef};
use concord_net::dial_each;
use concord_quic::io_error;
use tokio::sync::mpsc;

use self::client::{BudTunnel, Connector};
use self::config::BudConfig;
use self::hop::HopMemory;
use self::rate::RateMemory;
use self::stream::{open_early_fast, read_connect_response, wrap_ready_stream};
use self::udp_session::BudPackets;
use self::wire::encode_tcp_request;
use crate::ctx::{BuildCtx, BuildError};
use crate::node::{Egress, resolve_server};
use crate::session_slot::SessionSlot;

const UDP_SESSION_CHAN: usize = 128;

pub(crate) struct Bud {
    info: OutboundInfo,
    config: BudConfig,
    egress: Egress,
    tasks: Tasks,
    hop_memory: Arc<HopMemory>,
    rate_memory: Arc<RateMemory>,
    slot: SessionSlot<BudTunnel>,
    next_session_id: AtomicU64,
}

impl Bud {
    async fn establish(&self, cx: &DialCx<'_>) -> io::Result<Arc<BudTunnel>> {
        let proxy_cx = DialCx::new(cx.env, Initiator::Proxy, cx.deadline);
        let connector = Connector {
            config: &self.config,
            egress: &self.egress,
            tasks: &self.tasks,
            hop_memory: &self.hop_memory,
            rate_memory: &self.rate_memory,
        };
        if self.egress.via().is_some() {
            let remote =
                resolve_server(&proxy_cx, &self.config.server, self.egress.version()).await?;
            return connector.connect_addr(&proxy_cx, remote).await;
        }
        dial_each(
            &proxy_cx,
            &self.config.server,
            self.egress.version(),
            |addr| connector.connect_addr(&proxy_cx, addr),
        )
        .await
    }

    async fn tunnel(&self, cx: &DialCx<'_>) -> io::Result<Arc<BudTunnel>> {
        self.slot
            .offer(
                cx,
                |t| t.is_usable(),
                async |cx| self.establish(cx).await,
                |t| t.close(),
            )
            .await
    }
}

#[async_trait]
impl Outbound for Bud {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let tunnel = self.tunnel(cx).await?;
        let use_early_or_fast = self.config.fast_open
            || (self.config.zero_rtt && tunnel.outcome.zero_rtt.get().is_none());
        if use_early_or_fast {
            return open_early_fast(
                tunnel.conn.clone(),
                dst,
                self.config.padding,
                tunnel.clone(),
                tunnel.outcome.clone(),
                tunnel.ready_notify.clone(),
                tunnel.activity.clone(),
            )
            .await;
        }
        let req = encode_tcp_request(dst, self.config.padding).map_err(io::Error::from)?;
        let (mut send, mut recv) = match tunnel.conn.open_bi().await {
            Ok(pair) => pair,
            Err(err) => {
                self.slot.forget(&tunnel);
                return Err(io_error(err));
            }
        };
        tokio::io::AsyncWriteExt::write_all(&mut send, &req)
            .await
            .map_err(io_error)?;
        tunnel.activity.note_sent();
        let leftover = read_connect_response(&mut recv).await?;
        Ok(wrap_ready_stream(
            send,
            recv,
            leftover,
            tunnel.clone(),
            tunnel.activity.clone(),
        ))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if !self.info.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "bud udp disabled",
            ));
        }
        let tunnel = self.tunnel(cx).await?;
        {
            let notified = tunnel.ready_notify.notified();
            if tunnel.outcome.zero_rtt.get().is_none() {
                notified.await;
            }
        }
        if !tunnel.is_usable() {
            self.slot.forget(&tunnel);
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "bud tunnel closed during handshake",
            ));
        }
        if !tunnel.udp.udp_enabled.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "bud server disabled udp",
            ));
        }
        let id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(UDP_SESSION_CHAN);
        lock(&tunnel.sessions).insert(id, tx);
        Ok(Arc::new(BudPackets::new(
            id,
            tunnel.udp.clone(),
            tunnel.sessions.clone(),
            rx,
            tunnel,
        )))
    }

    fn reset_sessions(&self) {
        if let Some(t) = self.slot.reset() {
            t.close();
        }
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &BudOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let config = BudConfig::from_opts(opts, &def.common, ctx)?;
    let egress = Egress::new(&def.name, &def.common);
    let info = egress.info(OutboundKind::Bud, opts.server.trim(), opts.port, config.udp);
    Ok(Arc::new(Bud {
        info,
        config,
        egress,
        tasks: ctx.tasks.clone(),
        hop_memory: Arc::new(HopMemory::default()),
        rate_memory: Arc::new(RateMemory::default()),
        slot: SessionSlot::default(),
        next_session_id: AtomicU64::new(1),
    }))
}
