use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use concord_common::layered::{HeadRead, ReadLayer};
use concord_common::sync::lock;
use concord_common::{Address, BoxRead, BoxStream, BoxWrite, Stream};
use concord_quic::{QuicStream, io_error};
use quinn::{Connection, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use super::mask::ClientOutcome;
use super::wire::{MAX_RESPONSE_HEAD, decode_tcp_response, encode_tcp_request, map_connect_status};

pub(crate) const FIRST_FLIGHT_DATA: usize = 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(crate) struct StreamActivity {
    pub(crate) frames_sent: AtomicU64,
    pub(crate) frames_received: AtomicU64,
}

impl StreamActivity {
    pub(crate) fn note_sent(&self) {
        self.frames_sent.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn note_received(&self) {
        self.frames_received.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) async fn read_connect_response(recv: &mut RecvStream) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(16);
    let mut chunk = [0u8; 64];
    loop {
        if let Some((status, used)) = decode_tcp_response(&head).map_err(io::Error::from)? {
            map_connect_status(status)?;
            return Ok(head.get(used..).unwrap_or_default().to_vec());
        }
        if head.len() > MAX_RESPONSE_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized bud response",
            ));
        }
        let read = tokio::time::timeout(REQUEST_TIMEOUT, recv.read(&mut chunk))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
            .map_err(io_error)?;
        let Some(n) = read else {
            return Err(io::ErrorKind::UnexpectedEof.into());
        };
        if let Some(s) = chunk.get(..n) {
            head.extend_from_slice(s);
        }
    }
}

enum LeftoverPhase {
    Buffered { leftover: Vec<u8>, pos: usize },
    Passthrough,
}

pub(crate) struct LeftoverHead {
    phase: LeftoverPhase,
    activity: Arc<StreamActivity>,
}

impl LeftoverHead {
    pub(crate) fn new(leftover: Vec<u8>, activity: Arc<StreamActivity>) -> Self {
        let phase = if leftover.is_empty() {
            LeftoverPhase::Passthrough
        } else {
            LeftoverPhase::Buffered { leftover, pos: 0 }
        };
        Self { phase, activity }
    }
}

impl ReadLayer for LeftoverHead {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let LeftoverPhase::Buffered { leftover, pos } = &mut self.phase {
            if let Some(rest) = leftover.get(*pos..).filter(|s| !s.is_empty()) {
                let take = rest.len().min(out.remaining());
                out.put_slice(rest.get(..take).unwrap_or_default());
                *pos += take;
                self.activity.note_received();
                if *pos >= leftover.len() {
                    self.phase = LeftoverPhase::Passthrough;
                }
                return Poll::Ready(Ok(()));
            }
            self.phase = LeftoverPhase::Passthrough;
        }
        let res = ready!(Pin::new(inner).poll_read(cx, out));
        if res.is_ok() {
            self.activity.note_received();
        }
        Poll::Ready(res)
    }
}

enum FastHeadPhase {
    Response(Vec<u8>),
    Body { leftover: Vec<u8>, pos: usize },
    Passthrough,
}

pub(crate) struct FastHead {
    phase: FastHeadPhase,
    activity: Arc<StreamActivity>,
}

impl FastHead {
    pub(crate) fn new(activity: Arc<StreamActivity>) -> Self {
        Self {
            phase: FastHeadPhase::Response(Vec::new()),
            activity,
        }
    }
}

impl ReadLayer for FastHead {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match &mut self.phase {
                FastHeadPhase::Passthrough => {
                    let res = ready!(Pin::new(inner).poll_read(cx, out));
                    if res.is_ok() {
                        self.activity.note_received();
                    }
                    return Poll::Ready(res);
                }
                FastHeadPhase::Body { leftover, pos } => {
                    if let Some(rest) = leftover.get(*pos..).filter(|s| !s.is_empty()) {
                        let take = rest.len().min(out.remaining());
                        out.put_slice(rest.get(..take).unwrap_or_default());
                        *pos += take;
                        self.activity.note_received();
                        if *pos >= leftover.len() {
                            self.phase = FastHeadPhase::Passthrough;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    self.phase = FastHeadPhase::Passthrough;
                }
                FastHeadPhase::Response(head) => {
                    let mut chunk = [0u8; 2048];
                    let mut read = ReadBuf::new(&mut chunk);
                    ready!(Pin::new(&mut *inner).poll_read(cx, &mut read))?;
                    let filled = read.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    self.activity.note_received();
                    head.extend_from_slice(filled);
                    match decode_tcp_response(head).map_err(io::Error::from)? {
                        Some((status, used)) => {
                            map_connect_status(status)?;
                            let leftover = head.get(used..).unwrap_or_default().to_vec();
                            self.phase = if leftover.is_empty() {
                                FastHeadPhase::Passthrough
                            } else {
                                FastHeadPhase::Body { leftover, pos: 0 }
                            };
                        }
                        None if head.len() > MAX_RESPONSE_HEAD => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "oversized bud response",
                            )));
                        }
                        None => {}
                    }
                }
            }
        }
    }
}

pub(crate) fn wrap_ready_stream(
    send: SendStream,
    recv: RecvStream,
    leftover: Vec<u8>,
    hold: Arc<dyn Send + Sync>,
    activity: Arc<StreamActivity>,
) -> BoxStream {
    Box::new(HeadRead::new(
        QuicStream::new(send, recv, Box::new(hold)),
        LeftoverHead::new(leftover, activity),
    ))
}

type ReplayFuture = Pin<Box<dyn Future<Output = io::Result<(SendStream, RecvStream)>> + Send>>;

struct EarlyCore {
    conn: Connection,
    _hold: Arc<dyn Send + Sync>,
    outcome: Arc<ClientOutcome>,
    ready_notify: Arc<Notify>,
    activity: Arc<StreamActivity>,
    send: SendStream,
    recv: RecvStream,
    request: Vec<u8>,
    req_pos: usize,
    written: Vec<u8>,
    shutdown: bool,
    response_buf: Vec<u8>,
    response_done: bool,
    leftover: Vec<u8>,
    leftover_pos: usize,
    replayed: bool,
    replay_fut: Option<ReplayFuture>,
}

impl EarlyCore {
    fn maybe_clear_replay(&mut self) {
        if self.outcome.zero_rtt.get().copied() == Some(true) || self.replayed {
            self.written.clear();
        }
    }

    fn needs_replay(&self) -> bool {
        !self.replayed && self.outcome.zero_rtt.get().copied() != Some(true)
    }

    fn start_replay(&mut self) {
        if self.replay_fut.is_some() {
            return;
        }
        let conn = self.conn.clone();
        let outcome = self.outcome.clone();
        let ready_notify = self.ready_notify.clone();
        let req = self.request.clone();
        let data = self.written.clone();
        let finish_after = self.shutdown;
        self.replay_fut = Some(Box::pin(async move {
            while outcome.zero_rtt.get().is_none() {
                if let Some(reason) = conn.close_reason() {
                    return Err(io::Error::other(reason));
                }
                ready_notify.notified().await;
            }
            if outcome.zero_rtt.get().copied() == Some(true) {
                return Err(io::Error::other("0-RTT stream failed after acceptance"));
            }
            let (mut send, recv) = conn.open_bi().await.map_err(io_error)?;
            send.write_all(&req).await.map_err(io_error)?;
            if !data.is_empty() {
                send.write_all(&data).await.map_err(io_error)?;
            }
            if finish_after {
                send.finish().map_err(io_error)?;
            }
            Ok((send, recv))
        }));
    }

    fn poll_replay(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(fut) = &mut self.replay_fut else {
            return Poll::Ready(Ok(()));
        };
        let res = ready!(fut.as_mut().poll(cx));
        self.replay_fut = None;
        let (send, recv) = res?;
        self.send = send;
        self.recv = recv;
        self.req_pos = self.request.len();
        self.response_buf.clear();
        self.response_done = false;
        self.leftover.clear();
        self.leftover_pos = 0;
        self.replayed = true;
        self.written.clear();
        Poll::Ready(Ok(()))
    }

    fn poll_write_inner(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        loop {
            if self.replay_fut.is_some() {
                ready!(self.poll_replay(cx))?;
            }
            self.maybe_clear_replay();
            while self.req_pos < self.request.len() {
                let pending = self.request.get(self.req_pos..).unwrap_or_default();
                match Pin::new(&mut self.send).poll_write(cx, pending) {
                    Poll::Ready(Ok(n)) => {
                        self.req_pos += n;
                        self.activity.note_sent();
                    }
                    Poll::Ready(Err(err)) => {
                        if self.needs_replay() {
                            self.start_replay();
                            continue;
                        }
                        return Poll::Ready(Err(io_error(err)));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            match Pin::new(&mut self.send).poll_write(cx, data) {
                Poll::Ready(Ok(n)) => {
                    self.activity.note_sent();
                    if self.needs_replay() && self.written.len() < FIRST_FLIGHT_DATA {
                        let room = FIRST_FLIGHT_DATA - self.written.len();
                        let take = n.min(room);
                        if let Some(s) = data.get(..take) {
                            self.written.extend_from_slice(s);
                        }
                    }
                    return Poll::Ready(Ok(n));
                }
                Poll::Ready(Err(err)) => {
                    if self.needs_replay() {
                        self.start_replay();
                        continue;
                    }
                    return Poll::Ready(Err(io_error(err)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.replay_fut.is_some() {
                ready!(self.poll_replay(cx))?;
            }
            if self.req_pos < self.request.len() {
                ready!(self.poll_write_inner(cx, &[]))?;
            }
            match Pin::new(&mut self.send).poll_flush(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(err)) => {
                    if self.needs_replay() {
                        self.start_replay();
                        continue;
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_shutdown_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdown = true;
        loop {
            if self.replay_fut.is_some() {
                ready!(self.poll_replay(cx))?;
            }
            if self.req_pos < self.request.len() {
                ready!(self.poll_write_inner(cx, &[]))?;
            }
            match Pin::new(&mut self.send).poll_shutdown(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(err)) => {
                    if self.needs_replay() {
                        self.start_replay();
                        continue;
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.replay_fut.is_some() {
                ready!(self.poll_replay(cx))?;
            }
            self.maybe_clear_replay();
            if self.req_pos < self.request.len() {
                match self.poll_write_inner(cx, &[]) {
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.response_done {
                if let Some(rest) = self
                    .leftover
                    .get(self.leftover_pos..)
                    .filter(|s| !s.is_empty())
                {
                    let take = rest.len().min(out.remaining());
                    out.put_slice(rest.get(..take).unwrap_or_default());
                    self.leftover_pos += take;
                    self.activity.note_received();
                    if self.leftover_pos >= self.leftover.len() {
                        self.leftover = Vec::new();
                    }
                    return Poll::Ready(Ok(()));
                }
                match AsyncRead::poll_read(Pin::new(&mut self.recv), cx, out) {
                    Poll::Ready(Ok(())) => {
                        self.activity.note_received();
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let mut chunk = [0u8; 2048];
            let mut read = ReadBuf::new(&mut chunk);
            match AsyncRead::poll_read(Pin::new(&mut self.recv), cx, &mut read) {
                Poll::Ready(Ok(())) => {
                    let got = read.filled();
                    if got.is_empty() {
                        if self.needs_replay() {
                            self.start_replay();
                            continue;
                        }
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    self.activity.note_received();
                    self.response_buf.extend_from_slice(got);
                    match decode_tcp_response(&self.response_buf).map_err(io::Error::from)? {
                        Some((status, used)) => {
                            map_connect_status(status)?;
                            self.leftover =
                                self.response_buf.get(used..).unwrap_or_default().to_vec();
                            self.response_buf = Vec::new();
                            self.response_done = true;
                        }
                        None if self.response_buf.len() > MAX_RESPONSE_HEAD => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "oversized bud response",
                            )));
                        }
                        None => {}
                    }
                }
                Poll::Ready(Err(err)) => {
                    if self.needs_replay() {
                        self.start_replay();
                        continue;
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

pub(crate) struct EarlyStream {
    core: Arc<Mutex<EarlyCore>>,
}

impl EarlyStream {
    #[expect(clippy::too_many_arguments, reason = "stream initialization helper")]
    pub(crate) fn new(
        conn: Connection,
        send: SendStream,
        recv: RecvStream,
        request: Vec<u8>,
        hold: Arc<dyn Send + Sync>,
        outcome: Arc<ClientOutcome>,
        ready_notify: Arc<Notify>,
        activity: Arc<StreamActivity>,
    ) -> Self {
        Self {
            core: Arc::new(Mutex::new(EarlyCore {
                conn,
                _hold: hold,
                outcome,
                ready_notify,
                activity,
                send,
                recv,
                request,
                req_pos: 0,
                written: Vec::new(),
                shutdown: false,
                response_buf: Vec::new(),
                response_done: false,
                leftover: Vec::new(),
                leftover_pos: 0,
                replayed: false,
                replay_fut: None,
            })),
        }
    }
}

pub(crate) struct EarlyHalf(Arc<Mutex<EarlyCore>>);

impl AsyncRead for EarlyHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        lock(&self.0).poll_read_inner(cx, buf)
    }
}

impl AsyncWrite for EarlyHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        lock(&self.0).poll_write_inner(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        lock(&self.0).poll_flush_inner(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        lock(&self.0).poll_shutdown_inner(cx)
    }
}

impl AsyncRead for EarlyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        lock(&self.core).poll_read_inner(cx, buf)
    }
}

impl AsyncWrite for EarlyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        lock(&self.core).poll_write_inner(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        lock(&self.core).poll_flush_inner(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        lock(&self.core).poll_shutdown_inner(cx)
    }
}

impl Stream for EarlyStream {
    concord_common::stream_policy!(
        own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
                 tcp, peer_addr, needs_handshake, direct, into_tcp
    );

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        (
            Box::new(EarlyHalf(self.core.clone())),
            Box::new(EarlyHalf(self.core)),
        )
    }
}

pub(crate) async fn open_early_fast(
    conn: Connection,
    dst: &Address,
    max_padding: u16,
    hold: Arc<dyn Send + Sync>,
    outcome: Arc<ClientOutcome>,
    ready_notify: Arc<Notify>,
    activity: Arc<StreamActivity>,
) -> io::Result<BoxStream> {
    let request = encode_tcp_request(dst, max_padding).map_err(io::Error::from)?;
    let (mut send, recv) = conn.open_bi().await.map_err(io_error)?;
    let early_pending = outcome.zero_rtt.get().is_none();
    if early_pending {
        return Ok(Box::new(EarlyStream::new(
            conn,
            send,
            recv,
            request,
            hold,
            outcome,
            ready_notify,
            activity,
        )));
    }
    send.write_all(&request).await.map_err(io_error)?;
    activity.note_sent();
    Ok(Box::new(HeadRead::new(
        QuicStream::new(send, recv, Box::new(hold)),
        FastHead::new(activity),
    )))
}
