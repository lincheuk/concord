use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use concord_common::Tasks;
use concord_common::sync::lock;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use super::hop::{Hop, HopShared, PortSet, each_tag, random_below};
use super::mask::{ClientAdmission, ClientOutcome, Mask};

const NOTE_EXPIRE_SECS: u16 = 2;
const NOTE_SWEEP_INTERVAL: Duration = Duration::from_secs(2);
const SCRATCH_CAP: usize = 2048;

pub(crate) struct BudUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    canonical_server: SocketAddr,
    ports: PortSet,
    mask: Option<Mask>,
    admission: Option<ClientAdmission>,
    hop: Option<Mutex<Hop>>,
    hop_shared: Option<Arc<HopShared>>,
    epoch: Instant,
    rx_scratch: Mutex<BytesMut>,
    tx_scratch: Mutex<Vec<u8>>,
}

impl BudUdpSocket {
    pub(crate) fn stealth(
        inner: Arc<dyn AsyncUdpSocket>,
        canonical_server: SocketAddr,
        mask: Mask,
        outcome: Arc<ClientOutcome>,
        closed: Arc<AtomicBool>,
        hop: Option<Hop>,
        tasks: &Tasks,
    ) -> Arc<Self> {
        let ports = hop.as_ref().map_or_else(
            || PortSet::from_port(canonical_server.port()),
            |h| h.shared().ports.clone(),
        );
        let hop_shared = hop.as_ref().map(|h| h.shared().clone());
        if let Some(shared) = &hop_shared {
            let shared_weak = Arc::downgrade(shared);
            let epoch = Instant::now();
            tasks.spawn(async move {
                let mut ticker = tokio::time::interval(NOTE_SWEEP_INTERVAL);
                loop {
                    ticker.tick().await;
                    let Some(shared) = shared_weak.upgrade() else {
                        break;
                    };
                    let now = epoch.elapsed().as_secs() as u16;
                    shared.arrivals.expire(now, NOTE_EXPIRE_SECS);
                }
            });
        }
        Arc::new(Self {
            inner,
            canonical_server,
            ports,
            mask: Some(mask),
            admission: Some(ClientAdmission::new(canonical_server, outcome, closed)),
            hop: hop.map(Mutex::new),
            hop_shared,
            epoch: Instant::now(),
            rx_scratch: Mutex::new(BytesMut::with_capacity(SCRATCH_CAP)),
            tx_scratch: Mutex::new(Vec::with_capacity(SCRATCH_CAP)),
        })
    }

    pub(crate) fn h3_ecn_stripped(
        inner: Arc<dyn AsyncUdpSocket>,
        canonical_server: SocketAddr,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            canonical_server,
            ports: PortSet::from_port(canonical_server.port()),
            mask: None,
            admission: None,
            hop: None,
            hop_shared: None,
            epoch: Instant::now(),
            rx_scratch: Mutex::new(BytesMut::new()),
            tx_scratch: Mutex::new(Vec::new()),
        })
    }
}

impl fmt::Debug for BudUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudUdpSocket")
            .field("server", &self.canonical_server)
            .field("masked", &self.mask.is_some())
            .field("hopping", &self.hop_shared.is_some())
            .finish()
    }
}

impl AsyncUdpSocket for BudUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let now = Instant::now();
        let (dest, copy_to) = if let Some(hop_mutex) = &self.hop {
            let mut hop = lock(hop_mutex);
            let dest = hop.destination(now, &mut random_below);
            let copy_to = hop.duplicate_destination(transmit.contents, &mut random_below);
            (dest, copy_to)
        } else {
            (transmit.destination, None)
        };

        let result = if let Some(mask) = &self.mask {
            let mut tx = lock(&self.tx_scratch);
            tx.clear();
            tx.extend_from_slice(transmit.contents);
            if !mask.mask(&mut tx) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "bud datagram too short to mask",
                ));
            }
            let wrapped = Transmit {
                destination: dest,
                ecn: None,
                contents: &tx,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            let sent = self.inner.try_send(&wrapped);
            if sent.is_ok()
                && let Some(other) = copy_to
            {
                let copy = Transmit {
                    destination: other,
                    ..wrapped
                };
                // Best effort: a copy that does not fit the socket buffer is no loss.
                let _ = self.inner.try_send(&copy);
            }
            sent
        } else {
            let wrapped = Transmit {
                destination: dest,
                ecn: None,
                contents: transmit.contents,
                segment_size: transmit.segment_size,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&wrapped)
        };

        if result.is_ok()
            && let Some(hop_mutex) = &self.hop
        {
            lock(hop_mutex).sent(now, 1);
        }
        result
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(mask) = &self.mask else {
            let ready = match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(n)) => n,
                other => return other,
            };
            for slot in meta.iter_mut().take(ready) {
                slot.ecn = None;
            }
            return Poll::Ready(Ok(ready));
        };

        loop {
            let n = match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(n)) => n,
                other => return other,
            };
            if n == 0 {
                return Poll::Ready(Ok(0));
            }
            let mut kept = 0usize;
            for i in 0..n {
                let (Some(src_meta), Some(src_buf)) = (meta.get(i).copied(), bufs.get_mut(i))
                else {
                    continue;
                };
                if src_meta.addr.ip().to_canonical() != self.canonical_server.ip().to_canonical()
                    || !self.ports.contains(src_meta.addr.port())
                {
                    continue;
                }
                let src_port = src_meta.addr.port();
                let mut rx = lock(&self.rx_scratch);
                let step = src_meta.stride.max(src_meta.len);
                let mut offset = 0usize;
                let mut any_in_meta = false;
                while offset < src_meta.len {
                    let end = (offset + step).min(src_meta.len);
                    let Some(chunk) = src_buf.get_mut(offset..end) else {
                        break;
                    };
                    offset = end;
                    rx.clear();
                    rx.extend_from_slice(chunk);
                    let Some(shape) = mask.unmask(&mut rx) else {
                        continue;
                    };
                    let mut presented = src_meta.addr;
                    presented.set_port(self.canonical_server.port());
                    if let Some(adm) = &self.admission
                        && !adm.passes(shape, &rx, presented)
                    {
                        continue;
                    }
                    if let Some(shared) = &self.hop_shared {
                        let stamp = self.epoch.elapsed().as_secs() as u16;
                        each_tag(&rx, |tag| {
                            shared.arrivals.insert(tag, src_port, stamp);
                        });
                    }
                    if let Some(dst_chunk) = chunk.get_mut(..rx.len()) {
                        dst_chunk.copy_from_slice(&rx);
                        any_in_meta = true;
                        break;
                    }
                }
                if !any_in_meta {
                    continue;
                }
                if kept != i {
                    let len = rx.len();
                    if let Some(dst_buf) = bufs.get_mut(kept)
                        && let Some(dst_slice) = dst_buf.get_mut(..len)
                    {
                        dst_slice.copy_from_slice(&rx);
                    }
                }
                if let Some(m) = meta.get_mut(kept) {
                    m.addr = SocketAddr::new(src_meta.addr.ip(), self.canonical_server.port());
                    m.len = rx.len();
                    m.stride = rx.len();
                    m.ecn = None;
                    m.dst_ip = src_meta.dst_ip;
                }
                kept += 1;
            }
            if kept > 0 {
                return Poll::Ready(Ok(kept));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.mask.is_some() {
            1
        } else {
            self.inner.max_transmit_segments()
        }
    }

    fn max_receive_segments(&self) -> usize {
        if self.mask.is_some() {
            1
        } else {
            self.inner.max_receive_segments()
        }
    }

    fn may_fragment(&self) -> bool {
        false
    }
}
