use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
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
    /// Unmasked datagrams of a receive batch that did not fit the caller's slots: a GRO
    /// batch carries many datagrams in one slot, and each is handed on in a slot of its own.
    pending: Mutex<VecDeque<Unmasked>>,
}

struct Unmasked {
    addr: SocketAddr,
    dst_ip: Option<IpAddr>,
    data: Vec<u8>,
}

/// Moves pending datagrams into the caller's slots; the number filled.
fn drain(
    pending: &mut VecDeque<Unmasked>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
) -> usize {
    let mut filled = 0;
    while filled < bufs.len().min(meta.len()) {
        let Some(d) = pending.pop_front() else {
            break;
        };
        let (Some(buf), Some(m)) = (bufs.get_mut(filled), meta.get_mut(filled)) else {
            break;
        };
        let Some(dst) = buf.get_mut(..d.data.len()) else {
            continue;
        };
        dst.copy_from_slice(&d.data);
        m.addr = d.addr;
        m.len = d.data.len();
        m.stride = d.data.len();
        m.ecn = None;
        m.dst_ip = d.dst_ip;
        filled += 1;
    }
    filled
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
            pending: Mutex::new(VecDeque::new()),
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
            pending: Mutex::new(VecDeque::new()),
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
            {
                let mut pending = lock(&self.pending);
                let filled = drain(&mut pending, bufs, meta);
                if filled > 0 {
                    return Poll::Ready(Ok(filled));
                }
            }
            let n = match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(n)) => n,
                other => return other,
            };
            if n == 0 {
                return Poll::Ready(Ok(0));
            }
            let mut pending = lock(&self.pending);
            let mut rx = lock(&self.rx_scratch);
            for i in 0..n {
                let (Some(src_meta), Some(src_buf)) = (meta.get(i).copied(), bufs.get(i)) else {
                    continue;
                };
                if src_meta.addr.ip().to_canonical() != self.canonical_server.ip().to_canonical()
                    || !self.ports.contains(src_meta.addr.port())
                {
                    continue;
                }
                let src_port = src_meta.addr.port();
                let presented = SocketAddr::new(src_meta.addr.ip(), self.canonical_server.port());
                // Every datagram of a GRO batch, each `stride` bytes but the last.
                let step = if src_meta.stride == 0 {
                    src_meta.len
                } else {
                    src_meta.stride
                };
                let Some(batch) = src_buf.get(..src_meta.len) else {
                    continue;
                };
                for chunk in batch.chunks(step.max(1)) {
                    rx.clear();
                    rx.extend_from_slice(chunk);
                    let Some(shape) = mask.unmask(&mut rx) else {
                        continue;
                    };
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
                    pending.push_back(Unmasked {
                        addr: presented,
                        dst_ip: src_meta.dst_ip,
                        data: rx.to_vec(),
                    });
                }
            }
            drop(rx);
            let filled = drain(&mut pending, bufs, meta);
            if filled > 0 {
                return Poll::Ready(Ok(filled));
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
        // The inner socket coalesces (UDP GRO) whether or not we mask, and quinn sizes each
        // receive slot by this count: a one-datagram slot truncates a coalesced batch to its
        // first datagram. `poll_recv` splits batches, so the masked path takes them whole.
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hands out one coalesced receive, then stays pending.
    struct GroBatch {
        from: SocketAddr,
        batch: Mutex<Option<(Vec<u8>, usize)>>,
    }

    impl fmt::Debug for GroBatch {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("GroBatch").finish()
        }
    }

    #[derive(Debug)]
    struct Writable;

    impl UdpPoller for Writable {
        fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncUdpSocket for GroBatch {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(Writable)
        }

        fn try_send(&self, _: &Transmit<'_>) -> io::Result<()> {
            Ok(())
        }

        fn poll_recv(
            &self,
            _: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let Some((data, stride)) = lock(&self.batch).take() else {
                return Poll::Pending;
            };
            bufs[0][..data.len()].copy_from_slice(&data);
            meta[0] = RecvMeta {
                addr: self.from,
                len: data.len(),
                stride,
                ecn: None,
                dst_ip: None,
            };
            Poll::Ready(Ok(1))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.from)
        }
    }

    #[test]
    fn every_datagram_of_a_gro_batch_is_unmasked() {
        let server: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let mask = Mask::new(&[7; 16]);
        let sizes = [100usize, 100, 100, 60];
        let mut plain = Vec::new();
        let mut wire = Vec::new();
        for (i, &size) in sizes.iter().enumerate() {
            let mut d: Vec<u8> = (0..size).map(|b| (b * 31 + i) as u8).collect();
            d[0] = 0x40;
            plain.push(d.clone());
            assert!(mask.mask(&mut d));
            wire.extend_from_slice(&d);
        }
        let inner = Arc::new(GroBatch {
            from: server,
            batch: Mutex::new(Some((wire, 100))),
        });
        let socket = BudUdpSocket {
            inner,
            canonical_server: server,
            ports: PortSet::from_port(server.port()),
            mask: Some(mask),
            admission: None,
            hop: None,
            hop_shared: None,
            epoch: Instant::now(),
            rx_scratch: Mutex::new(BytesMut::new()),
            tx_scratch: Mutex::new(Vec::new()),
            pending: Mutex::new(VecDeque::new()),
        };

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut store = [[0u8; 512]; 3];
        let mut got = Vec::new();
        loop {
            let [a, b, c] = &mut store;
            let mut bufs = [IoSliceMut::new(a), IoSliceMut::new(b), IoSliceMut::new(c)];
            let mut meta = [RecvMeta::default(); 3];
            let n = match socket.poll_recv(&mut cx, &mut bufs, &mut meta) {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => panic!("{e}"),
                Poll::Pending => break,
            };
            for (buf, m) in bufs.iter().zip(&meta).take(n) {
                assert_eq!(m.addr, server);
                assert_eq!(m.stride, m.len);
                got.push(buf[..m.len].to_vec());
            }
        }
        assert_eq!(got, plain);
    }
}
