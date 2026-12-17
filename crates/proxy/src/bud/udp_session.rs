use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use concord_common::sync::lock;
use concord_common::{Address, PacketBuf, PacketSession};
use tokio::sync::mpsc;

use super::client::SessionMap;
use super::crypto::BudError;
use super::udp::{DatagramBudget, Direction, FlowKey, Mux, UdpCounters};

pub(crate) struct UdpTunnelState {
    pub(crate) conn: quinn::Connection,
    pub(crate) mux: Mutex<Mux>,
    pub(crate) budget: DatagramBudget,
    pub(crate) block_quic: Arc<AtomicBool>,
    pub(crate) udp_enabled: AtomicBool,
    pub(crate) counters: Arc<UdpCounters>,
}

pub(crate) struct BudPackets {
    id: u64,
    tunnel: Arc<UdpTunnelState>,
    sessions: SessionMap,
    receiver: Mutex<mpsc::Receiver<(Bytes, Address)>>,
    _hold: Arc<dyn Send + Sync>,
}

impl BudPackets {
    pub(crate) fn new(
        id: u64,
        tunnel: Arc<UdpTunnelState>,
        sessions: SessionMap,
        receiver: mpsc::Receiver<(Bytes, Address)>,
        hold: Arc<dyn Send + Sync>,
    ) -> Self {
        Self {
            id,
            tunnel,
            sessions,
            receiver: Mutex::new(receiver),
            _hold: hold,
        }
    }
}

impl Drop for BudPackets {
    fn drop(&mut self) {
        self.close();
    }
}

impl PacketSession for BudPackets {
    fn poll_send(
        &self,
        _cx: &mut Context<'_>,
        buf: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.tunnel.conn.close_reason().is_some() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if !self.tunnel.udp_enabled.load(Ordering::Acquire) {
            return Poll::Ready(Err(BudError::UdpDisabled.into()));
        }
        let Some(max_datagram) = self.tunnel.conn.max_datagram_size() else {
            return Poll::Ready(Err(BudError::UdpDisabled.into()));
        };
        let payload = buf.as_slice();
        let key = FlowKey {
            session: self.id,
            dest: dst.clone(),
        };
        let now = Instant::now();
        let admitted = self.tunnel.budget.admits(&self.tunnel.conn, payload.len());
        let mut datagrams = Vec::new();
        {
            let mut mux = lock(&self.tunnel.mux);
            let block = self.tunnel.block_quic.load(Ordering::Acquire);
            if !mux.observe_uplink(&key, payload, block, now) {
                return Poll::Ready(Ok(()));
            }
            if !admitted {
                self.tunnel
                    .counters
                    .dropped_congested
                    .fetch_add(1, Ordering::Relaxed);
                return Poll::Ready(Ok(()));
            }
            mux.encode(
                &key,
                payload,
                Direction::Up,
                max_datagram,
                now,
                &mut datagrams,
            );
        }
        for dg in datagrams {
            match self.tunnel.conn.send_datagram(dg) {
                Ok(()) => {}
                Err(quinn::SendDatagramError::ConnectionLost(_)) => {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                Err(_) => break,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        let mut rx = lock(&self.receiver);
        match rx.poll_recv(cx) {
            Poll::Ready(Some((payload, addr))) => {
                buf.clear();
                let copy_len = payload.len().min(buf.spare_mut().len());
                if let (Some(dst), Some(src)) =
                    (buf.spare_mut().get_mut(..copy_len), payload.get(..copy_len))
                {
                    dst.copy_from_slice(src);
                }
                buf.advance(copy_len);
                Poll::Ready(Ok(addr))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn headroom(&self) -> usize {
        0
    }

    fn close(&self) {
        lock(&self.sessions).remove(&self.id);
        lock(&self.tunnel.mux).remove_session(self.id);
    }
}
