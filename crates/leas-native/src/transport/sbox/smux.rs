//! `smux` (protocol version 1) — the `SagerNet` fork pinned in `thirdparty/smux`
//! at `v1.5.50-sing-box-mod.1`, which is what `sing-mux` configures
//! (`DefaultConfig`: version 1, 32 KiB frames, no keepalive).
//!
//! Wire (`frame.go`): every frame is
//! `[1B version][1B command][2B length LE][4B stream id LE][payload]`.
//! Commands: `SYN=0`, `FIN=1`, `PSH=2`, `NOP=3` (`UPD=4` is v2-only).
//!
//! Version 1 has no per-stream window-update frames; this client bounds its
//! own in-flight payload at the reference's session bucket (4 MiB) and relies
//! on the transport's backpressure beyond that.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use parking_lot::Mutex;

use super::{FrameSender, MAX_QUEUED_FRAMES};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc};

use crate::BoxStream;

/// Version 1 (sing-mux's `smux.DefaultConfig().Version`).
pub const VERSION: u8 = 1;
/// Stream open.
pub const CMD_SYN: u8 = 0;
/// Stream half-close.
pub const CMD_FIN: u8 = 1;
/// Data frame.
pub const CMD_PSH: u8 = 2;
/// Keepalive (disabled here, like the reference).
pub const CMD_NOP: u8 = 3;
/// Version-2 window update (ignored by a v1 peer).
pub const CMD_UPD: u8 = 4;

/// `smux.DefaultConfig().MaxFrameSize`.
pub const MAX_FRAME: usize = 32 * 1024;
/// `smux.DefaultConfig().MaxReceiveBuffer`: this client's in-flight cap.
pub const MAX_INFLIGHT: usize = 4 * 1024 * 1024;

/// One frame header's encoded size.
pub const HEADER: usize = 8;

const FRAME_POOL_CAP: usize = 64;
const FRAME_MAX_CAPACITY: usize = 64 * 1024;

fn take_frame(frames: &Arc<Mutex<Vec<Vec<u8>>>>, capacity: usize) -> Vec<u8> {
    let mut pool = frames.lock();
    let mut out = pool.pop().unwrap_or_default();
    drop(pool);
    out.clear();
    if out.capacity() < capacity {
        out.reserve(capacity);
    }
    out
}

fn recycle_frame(frames: &Arc<Mutex<Vec<Vec<u8>>>>, mut frame: Vec<u8>) {
    if frame.capacity() == 0 || frame.capacity() > FRAME_MAX_CAPACITY {
        return;
    }
    frame.clear();
    let mut pool = frames.lock();
    if pool.len() < FRAME_POOL_CAP {
        pool.push(frame);
    }
    drop(pool);
}

fn encode_frame_into(out: &mut Vec<u8>, cmd: u8, sid: u32, payload: &[u8]) {
    out.clear();
    out.reserve(HEADER + payload.len());
    out.push(VERSION);
    out.push(cmd);
    out.extend_from_slice(
        &u16::try_from(payload.len())
            .expect("frame ≤ 65535")
            .to_le_bytes(),
    );
    out.extend_from_slice(&sid.to_le_bytes());
    out.extend_from_slice(payload);
}

fn encode_pooled(frames: &Arc<Mutex<Vec<Vec<u8>>>>, cmd: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = take_frame(frames, HEADER + payload.len());
    encode_frame_into(&mut out, cmd, sid, payload);
    out
}

/// Encode a frame header + payload.
#[must_use]
pub fn encode_frame(cmd: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame_into(&mut out, cmd, sid, payload);
    out
}

/// Decode one header: `(cmd, sid, length)`.
#[must_use]
pub const fn decode_header(header: &[u8; HEADER]) -> Option<(u8, u32, u16)> {
    if header[0] != VERSION {
        return None;
    }
    let cmd = header[1];
    let len = u16::from_le_bytes([header[2], header[3]]);
    let sid = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    Some((cmd, sid, len))
}

/// An event delivered to a stream.
enum Event {
    Data(Bytes),
    End,
    Error(io::Error),
}

/// In-flight payload accounting shared by every stream of one session.
///
/// The counter, the parked writers and the writer task's liveness sit under
/// one mutex, so a release cannot land between a writer's check and its park
/// (issue 083).
struct Inflight {
    state: Mutex<InflightState>,
}

struct InflightState {
    bytes: usize,
    wakers: Vec<Waker>,
    dead: bool,
}

/// The outcome of a reservation attempt.
enum Reservation {
    /// The bytes are reserved.
    Added,
    /// Over the cap: the waker is parked until a release.
    Wait,
    /// The writer task exited; the caller must fail with `BrokenPipe`.
    Dead,
}

impl Inflight {
    const fn new() -> Self {
        Self {
            state: Mutex::new(InflightState {
                bytes: 0,
                wakers: Vec::new(),
                dead: false,
            }),
        }
    }

    /// Try to reserve `n` bytes, parking the caller when over the cap.
    fn try_add(&self, n: usize, cx: &Context<'_>) -> Reservation {
        let mut state = self.state.lock();
        if state.dead {
            return Reservation::Dead;
        }
        if state.bytes + n > MAX_INFLIGHT {
            state.wakers.push(cx.waker().clone());
            return Reservation::Wait;
        }
        state.bytes += n;
        Reservation::Added
    }

    /// Return `n` bytes and re-check every parked writer.
    fn release(&self, n: usize) {
        let wakers = {
            let mut state = self.state.lock();
            if state.dead {
                return;
            }
            state.bytes = state.bytes.saturating_sub(n);
            std::mem::take(&mut state.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
    }

    /// The writer task exited: zero the counter and fail every parked writer.
    fn kill(&self) {
        let wakers = {
            let mut state = self.state.lock();
            if state.dead {
                return;
            }
            state.dead = true;
            state.bytes = 0;
            std::mem::take(&mut state.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
    }
}

/// Session-wide receive budget: the reference's `MaxReceiveBuffer` token
/// bucket (`thirdparty/smux/session.go:394`).
///
/// v1 has no per-stream window, so the reader reserves a frame's payload and
/// stops reading only once the budget is spent; the consuming stream returns
/// the bytes it handed up. The reader's wait sits inside its `close_rx`
/// select, so teardown still wins (issue 105).
struct Bucket {
    used: Mutex<usize>,
    notify: Notify,
}

impl Bucket {
    fn new() -> Self {
        Self {
            used: Mutex::new(0),
            notify: Notify::new(),
        }
    }

    /// Reserve `n` bytes, waiting while the budget is exhausted.
    async fn reserve(&self, n: usize) {
        loop {
            let admitted = {
                let mut used = self.used.lock();
                let admitted = *used + n <= MAX_INFLIGHT;
                if admitted {
                    *used += n;
                }
                drop(used);
                admitted
            };
            if admitted {
                return;
            }
            self.notify.notified().await;
        }
    }

    /// Return consumed bytes to the budget.
    fn release(&self, n: usize) {
        {
            let mut used = self.used.lock();
            *used = used.saturating_sub(n);
        }
        self.notify.notify_one();
    }
}

/// A live smux session.
pub struct SmuxSession {
    tx: FrameSender,
    streams: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<Event>>>>,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    next_id: AtomicU32,
    inflight: Arc<Inflight>,
    bucket: Arc<Bucket>,
    dead: Arc<AtomicBool>,
    /// Fires when the session handle is dropped: the reader must exit and
    /// release its half (otherwise an idle carrier would keep the transport
    /// alive forever once the pool evicts it).
    #[allow(dead_code)] // held so dropping the session closes the reader
    close: tokio::sync::watch::Sender<bool>,
}

impl SmuxSession {
    /// Split the carrier into reader/writer tasks.
    ///
    /// # Errors
    ///
    /// Never fails today (the session is lazy); chip errors surface on the
    /// first write/read.
    #[must_use]
    pub fn new(carrier: BoxStream) -> Self {
        let (mut read_half, mut write_half) = tokio::io::split(carrier);
        let (raw_tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let frames = Arc::new(Mutex::new(Vec::new()));
        let streams = Arc::new(Mutex::new(
            HashMap::<u32, mpsc::UnboundedSender<Event>>::new(),
        ));
        let dead = Arc::new(AtomicBool::new(false));
        let queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (close, close_rx) = tokio::sync::watch::channel(false);
        let tx = FrameSender::new(
            raw_tx,
            Arc::clone(&queued),
            Arc::clone(&dead),
            close.clone(),
            MAX_QUEUED_FRAMES,
        );
        let inflight = Arc::new(Inflight::new());
        let bucket = Arc::new(Bucket::new());

        let write_inflight = Arc::clone(&inflight);
        let write_frames = Arc::clone(&frames);
        let write_queued = Arc::clone(&queued);
        let mut write_close = close.subscribe();
        tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    _ = write_close.changed() => break,
                    frame = rx.recv() => match frame {
                        Some(frame) => frame,
                        None => break,
                    },
                };
                write_queued.fetch_sub(1, Ordering::Release);
                let is_data = frame[1] == CMD_PSH;
                let payload = if is_data {
                    usize::from(u16::from_le_bytes([frame[2], frame[3]]))
                } else {
                    0
                };
                if let Err(error) = write_half.write_all(&frame).await {
                    recycle_frame(&write_frames, frame);
                    tracing::debug!(%error, "sbox smux writer stopped");
                    break;
                }
                if is_data {
                    write_inflight.release(payload);
                }
                recycle_frame(&write_frames, frame);
            }
            write_inflight.kill();
            let _ = write_half.shutdown().await;
        });

        let reader_tx = tx.clone();
        let read_frames = Arc::clone(&frames);
        let read_streams = Arc::clone(&streams);
        let read_bucket = Arc::clone(&bucket);
        let read_dead = Arc::clone(&dead);
        tokio::spawn(async move {
            let mut header = [0u8; HEADER];
            let mut close_rx = close_rx;
            'session: loop {
                tokio::select! {
                    _ = close_rx.changed() => break,
                    read = read_half.read_exact(&mut header) => {
                        if let Err(error) = read {
                            tracing::debug!(%error, "sbox smux reader stopped");
                            break;
                        }
                    }
                }
                let Some((cmd, sid, len)) = decode_header(&header) else {
                    break;
                };
                let reserved = usize::from(len);
                if reserved > 0 {
                    // The only place the reader may wait: the session's byte
                    // budget. `close_rx` preempts it so teardown never queues
                    // behind a consumer that stopped reading (issue 105).
                    tokio::select! {
                        _ = close_rx.changed() => break,
                        () = read_bucket.reserve(reserved) => {}
                    }
                }
                let payload = if len == 0 {
                    Bytes::new()
                } else {
                    let mut buf = vec![0u8; reserved];
                    tokio::select! {
                        _ = close_rx.changed() => break,
                        read = read_half.read_exact(&mut buf) => {
                            if read.is_err() { break; }
                        }
                    }
                    Bytes::from(buf)
                };
                // A command the session does not know is fatal whether or not
                // the stream id is open (reference: `notifyProtoError`); the
                // payload was consumed above, so framing stays in sync.
                if !matches!(cmd, CMD_SYN | CMD_FIN | CMD_PSH | CMD_NOP | CMD_UPD) {
                    break 'session;
                }
                // Delivery and the stream's `Drop` (drain + remove) share this
                // lock: a frame queued after the drain would be lost with the
                // receiver, its reserved budget with it.
                let release: bool;
                {
                    let streams = read_streams.lock();
                    if let Some(stream) = streams.get(&sid) {
                        match cmd {
                            CMD_PSH => {
                                // The stream may have closed while this frame
                                // was in flight; dropping one frame is not a
                                // carrier failure.
                                release = stream.send(Event::Data(payload)).is_err();
                            }
                            CMD_FIN => {
                                let _ = stream.send(Event::End);
                                // A FIN carries no data: its payload is dropped.
                                release = true;
                            }
                            // Known non-data commands carry no payload.
                            _ => release = true,
                        }
                    } else {
                        if cmd == CMD_SYN {
                            // We are a client: reject a server-initiated stream.
                            let _ = reader_tx.send(encode_pooled(&read_frames, CMD_FIN, sid, &[]));
                        }
                        // Nobody will consume this payload: hand its budget back.
                        release = true;
                    }
                }
                if release && reserved > 0 {
                    read_bucket.release(reserved);
                }
            }
            read_dead.store(true, Ordering::Release);
            let streams = read_streams.lock();
            for stream in streams.values() {
                let _ = stream.send(Event::Error(io::Error::other("sbox smux session closed")));
            }
        });

        Self {
            tx,
            streams,
            frames,
            // The reference's client starts at 1 and pre-increments by 2, so
            // the first stream id is 3.
            next_id: AtomicU32::new(3),
            inflight,
            bucket,
            dead,
            close,
        }
    }

    /// Whether the reader task has exited.
    #[must_use]
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    /// Open one stream.
    ///
    /// # Errors
    ///
    /// A dead session or an exhausted stream-id space.
    pub fn open(&self) -> io::Result<SmuxStream> {
        if self.is_dead() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sbox smux session is closed",
            ));
        }
        let id = self.next_id.fetch_add(2, Ordering::Relaxed);
        if id == 0 || id == u32::MAX {
            return Err(io::Error::other("sbox smux stream ids exhausted"));
        }
        let (data_tx, data_rx) = mpsc::unbounded_channel();
        self.streams.lock().insert(id, data_tx);
        if self
            .tx
            .send(encode_pooled(&self.frames, CMD_SYN, id, &[]))
            .is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sbox smux session is closed",
            ));
        }
        Ok(SmuxStream {
            id,
            rx: data_rx,
            tx: self.tx.clone(),
            streams: Arc::clone(&self.streams),
            frames: Arc::clone(&self.frames),
            inflight: Arc::clone(&self.inflight),
            bucket: Arc::clone(&self.bucket),
            read_eof: false,
            fin_sent: false,
            pending: None,
        })
    }
}

impl Drop for SmuxSession {
    fn drop(&mut self) {
        let _ = self.close.send(true);
    }
}

/// One smux stream.
pub struct SmuxStream {
    id: u32,
    rx: mpsc::UnboundedReceiver<Event>,
    tx: FrameSender,
    streams: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<Event>>>>,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    inflight: Arc<Inflight>,
    bucket: Arc<Bucket>,
    /// The peer half-closed (or the session died): reads return EOF.
    read_eof: bool,
    /// This side sent FIN (shutdown or drop).
    fin_sent: bool,
    /// The unread tail of a payload split by a short caller buffer.
    pending: Option<Bytes>,
}

impl Drop for SmuxStream {
    fn drop(&mut self) {
        if !self.fin_sent {
            let _ = self
                .tx
                .send(encode_pooled(&self.frames, CMD_FIN, self.id, &[]));
        }
        // Return every reserved byte this stream never handed up (the
        // reference's `recycleTokens`). The drain and the removal happen under
        // the same lock the reader delivers through, so a frame cannot be
        // queued after the drain and lost with the receiver.
        let held = {
            let mut streams = self.streams.lock();
            let mut held = self.pending.as_ref().map_or(0, Bytes::len);
            while let Ok(event) = self.rx.try_recv() {
                if let Event::Data(bytes) = event {
                    held += bytes.len();
                }
            }
            streams.remove(&self.id);
            held
        };
        if held > 0 {
            self.bucket.release(held);
        }
    }
}

impl AsyncRead for SmuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(pending) = self.pending.as_mut() {
            let take = pending.len().min(buf.remaining());
            buf.put_slice(&pending[..take]);
            let rest = pending.slice(take..);
            self.pending = if rest.is_empty() { None } else { Some(rest) };
            self.bucket.release(take);
            return Poll::Ready(Ok(()));
        }
        if self.read_eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(Event::Data(bytes))) => {
                let take = bytes.len().min(buf.remaining());
                buf.put_slice(&bytes[..take]);
                if take < bytes.len() {
                    self.pending = Some(bytes.slice(take..));
                }
                self.bucket.release(take);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Event::End) | None) => {
                self.read_eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Event::Error(error))) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for SmuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_FRAME);
        match self.inflight.try_add(take, cx) {
            Reservation::Added => {}
            Reservation::Wait => return Poll::Pending,
            Reservation::Dead => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "sbox smux writer stopped",
                )));
            }
        }
        if self
            .tx
            .send(encode_pooled(&self.frames, CMD_PSH, self.id, &buf[..take]))
            .is_err()
        {
            self.inflight.release(take);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sbox smux session is closed",
            )));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.fin_sent {
            self.fin_sent = true;
            let _ = self
                .tx
                .send(encode_pooled(&self.frames, CMD_FIN, self.id, &[]));
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    use super::*;

    #[test]
    fn frame_bytes_are_little_endian_and_ordered() {
        let frame = encode_frame(CMD_PSH, 3, b"hi");
        assert_eq!(
            frame,
            vec![1, 2, 2, 0, 3, 0, 0, 0, b'h', b'i'],
            "version, cmd, length LE, stream id LE, payload"
        );
        let header: [u8; HEADER] = frame[..HEADER].try_into().expect("header");
        assert_eq!(decode_header(&header), Some((CMD_PSH, 3, 2)));
    }

    /// A minimal smux server: echo every `PSH`, answer `FIN`.
    async fn serve(mut io: DuplexStream) {
        loop {
            let mut header = [0u8; HEADER];
            if io.read_exact(&mut header).await.is_err() {
                return;
            }
            let Some((cmd, sid, len)) = decode_header(&header) else {
                return;
            };
            let mut payload = vec![0u8; usize::from(len)];
            if !payload.is_empty() && io.read_exact(&mut payload).await.is_err() {
                return;
            }
            match cmd {
                CMD_PSH => {
                    if io
                        .write_all(&encode_frame(CMD_PSH, sid, &payload))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                CMD_FIN => {
                    let _ = io.write_all(&encode_frame(CMD_FIN, sid, &[])).await;
                    return;
                }
                _ => {}
            }
        }
    }

    #[tokio::test]
    async fn stream_round_trip_through_an_echo_peer() {
        let (client, server) = duplex(1 << 20);
        let server = tokio::spawn(serve(server));
        let session = SmuxSession::new(Box::new(client) as crate::BoxStream);
        let mut stream = session.open().expect("open");
        stream.write_all(b"hello").await.expect("write");
        stream.shutdown().await.expect("half-close");
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.expect("read");
        assert_eq!(got, b"hello");
        let _ = server.await;
    }

    #[tokio::test]
    async fn first_stream_id_is_three_and_ids_advance_by_two() {
        let (client, _server) = duplex(512);
        let session = SmuxSession::new(Box::new(client) as crate::BoxStream);
        let first = session.open().expect("first");
        let second = session.open().expect("second");
        assert_eq!(first.id, 3);
        assert_eq!(second.id, 5);
    }

    #[tokio::test]
    async fn a_bad_version_kills_the_session() {
        let (client, mut server) = duplex(512);
        server
            .write_all(&[2, CMD_NOP, 0, 0, 0, 0, 0, 0])
            .await
            .expect("bad version frame");
        let session = SmuxSession::new(Box::new(client) as crate::BoxStream);
        // The reader exits on the bad version; `open` then fails.
        for _ in 0..50 {
            if session.is_dead() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(session.is_dead(), "a wrong version must kill the session");
        assert!(session.open().is_err());
    }

    /// A waker that counts its wakes (issue 083).
    struct CountWake(AtomicU32);

    impl std::task::Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn counting_waker(counter: &Arc<CountWake>) -> Waker {
        Waker::from(Arc::clone(counter))
    }

    #[test]
    fn two_parked_writers_are_both_woken_by_one_release() {
        let inflight = Inflight::new();
        let a = Arc::new(CountWake(AtomicU32::new(0)));
        let b = Arc::new(CountWake(AtomicU32::new(0)));
        let wa = counting_waker(&a);
        let wb = counting_waker(&b);
        let ca = Context::from_waker(&wa);
        let cb = Context::from_waker(&wb);
        assert!(matches!(
            inflight.try_add(MAX_INFLIGHT, &ca),
            Reservation::Added
        ));
        assert!(matches!(inflight.try_add(1, &ca), Reservation::Wait));
        assert!(matches!(inflight.try_add(1, &cb), Reservation::Wait));
        inflight.release(1);
        assert_eq!(a.0.load(Ordering::Acquire), 1, "first parked writer");
        assert_eq!(b.0.load(Ordering::Acquire), 1, "second parked writer");
        assert!(matches!(inflight.try_add(1, &ca), Reservation::Added));
    }

    #[test]
    fn writer_exit_fails_every_parked_writer() {
        let inflight = Inflight::new();
        let a = Arc::new(CountWake(AtomicU32::new(0)));
        let b = Arc::new(CountWake(AtomicU32::new(0)));
        let wa = counting_waker(&a);
        let wb = counting_waker(&b);
        let ca = Context::from_waker(&wa);
        let cb = Context::from_waker(&wb);
        assert!(matches!(
            inflight.try_add(MAX_INFLIGHT, &ca),
            Reservation::Added
        ));
        assert!(matches!(inflight.try_add(1, &ca), Reservation::Wait));
        assert!(matches!(inflight.try_add(1, &cb), Reservation::Wait));
        inflight.kill();
        assert_eq!(a.0.load(Ordering::Acquire), 1);
        assert_eq!(b.0.load(Ordering::Acquire), 1);
        assert!(matches!(inflight.try_add(1, &ca), Reservation::Dead));
        assert!(matches!(inflight.try_add(1, &cb), Reservation::Dead));
        inflight.release(MAX_INFLIGHT);
        assert_eq!(inflight.state.lock().bytes, 0);
        assert!(matches!(inflight.try_add(1, &ca), Reservation::Dead));
    }

    #[tokio::test]
    async fn a_writer_exit_wakes_every_parked_writer() {
        let (client, server) = duplex(1024);
        let session = SmuxSession::new(Box::new(client) as crate::BoxStream);
        let mut a = session.open().expect("a");
        let mut b = session.open().expect("b");
        let a_task = tokio::spawn(async move { a.write_all(&vec![0u8; MAX_INFLIGHT + 1]).await });
        let b_task = tokio::spawn(async move { b.write_all(&vec![0u8; MAX_INFLIGHT + 1]).await });
        // The carrier takes one frame and parks the writer task; the pending
        // reservations then fill the session cap and both writers park.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                assert!(
                    !a_task.is_finished() && !b_task.is_finished(),
                    "a writer must park on the session cap, not finish"
                );
                let bytes = session.inflight.state.lock().bytes;
                if bytes == MAX_INFLIGHT {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("both writers must reach the session cap");
        drop(server);
        let a = tokio::time::timeout(std::time::Duration::from_secs(5), a_task)
            .await
            .expect("a writer must not park forever after the writer task exits")
            .expect("join");
        let b = tokio::time::timeout(std::time::Duration::from_secs(5), b_task)
            .await
            .expect("a writer must not park forever after the writer task exits")
            .expect("join");
        assert_eq!(
            a.expect_err("write after writer exit").kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            b.expect_err("write after writer exit").kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn a_stalled_consumer_does_not_stall_another_stream_or_teardown() {
        let (client, mut server) = duplex(1 << 20);
        let session = SmuxSession::new(Box::new(client) as crate::BoxStream);
        let _slow = session.open().expect("slow");
        let mut fast = session.open().expect("fast");
        let mut header = [0u8; HEADER];
        server.read_exact(&mut header).await.expect("syn");
        server.read_exact(&mut header).await.expect("syn");
        // Twenty frames fill the old 16-slot queue; 160 KiB stays far inside
        // the 4 MiB session budget.
        for _ in 0..20 {
            server
                .write_all(&encode_frame(CMD_PSH, 3, &vec![1u8; 8 * 1024]))
                .await
                .expect("slow stream data");
        }
        server
            .write_all(&encode_frame(CMD_PSH, 5, b"fast"))
            .await
            .expect("fast stream data");
        let mut got = [0u8; 4];
        tokio::time::timeout(std::time::Duration::from_secs(2), fast.read_exact(&mut got))
            .await
            .expect("a stalled stream must not stall another")
            .expect("read");
        assert_eq!(&got, b"fast");
        let dead = Arc::clone(&session.dead);
        drop(session);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !dead.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("carrier teardown must not wait for the stalled consumer");
    }

    #[tokio::test]
    async fn teardown_wins_while_the_receive_bucket_is_full() {
        let (client, mut server) = duplex(1 << 20);
        let session = SmuxSession::new(Box::new(client) as crate::BoxStream);
        let _slow = session.open().expect("slow");
        let mut header = [0u8; HEADER];
        server.read_exact(&mut header).await.expect("syn");
        // 128 frames spend the whole budget; the 129th parks the reader in
        // the bucket wait.
        for _ in 0..=MAX_INFLIGHT / MAX_FRAME {
            server
                .write_all(&encode_frame(CMD_PSH, 3, &vec![2u8; MAX_FRAME]))
                .await
                .expect("bucket data");
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let used = *session.bucket.used.lock();
                if used == MAX_INFLIGHT {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the reader must spend the whole budget");
        let dead = Arc::clone(&session.dead);
        drop(session);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !dead.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("teardown must preempt the bucket wait");
    }

    /// The reader reserves every frame's payload, but a `FIN` carrying bytes
    /// (v1 peers may append data) drops them: the reservation must be returned.
    #[tokio::test]
    async fn a_fin_frame_with_payload_returns_its_budget() {
        let (client, mut server) = duplex(1 << 16);
        let session = SmuxSession::new(Box::new(client) as crate::BoxStream);
        let mut stream = session.open().expect("open");
        let mut syn = [0u8; HEADER];
        server.read_exact(&mut syn).await.expect("syn");
        server
            .write_all(&encode_frame(CMD_FIN, 3, &vec![7u8; 8 * 1024]))
            .await
            .expect("fin with payload");
        let mut got = [0u8; 1];
        assert_eq!(
            stream.read(&mut got).await.expect("read"),
            0,
            "FIN closes the read half"
        );
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let used = *session.bucket.used.lock();
                if used == 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("a FIN's payload must not hold the session budget");
    }

    /// Dropping a stream drains its queue and removes the entry under the
    /// reader's delivery lock; every reserved byte is either drained here or
    /// released by the reader's lookup miss. The probe stream orders the
    /// frames, so once it answers the dead stream's budget must be settled.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_a_stream_does_not_leak_its_budget() {
        let (client, mut server) = duplex(1 << 20);
        let session = SmuxSession::new(Box::new(client) as crate::BoxStream);
        let mut header = [0u8; HEADER];
        for round in 0..200 {
            let stream = session.open().expect("open");
            let id = stream.id;
            server.read_exact(&mut header).await.expect("syn");
            for _ in 0..8 {
                server
                    .write_all(&encode_frame(CMD_PSH, id, &vec![3u8; 4 * 1024]))
                    .await
                    .expect("data");
            }
            drop(stream);
            let mut probe = session.open().expect("probe");
            let probe_id = probe.id;
            server.read_exact(&mut header).await.expect("probe syn");
            server
                .write_all(&encode_frame(CMD_PSH, probe_id, b"ok"))
                .await
                .expect("probe data");
            let mut got = [0u8; 2];
            probe.read_exact(&mut got).await.expect("probe read");
            let used = *session.bucket.used.lock();
            assert_eq!(used, 0, "round {round}: reserved bytes leaked");
        }
    }

    /// The reference kills the session on any unknown command
    /// (`session.go` default: `notifyProtoError`), whether or not the stream
    /// id is open. Consume the payload first so the framing stays in sync.
    #[tokio::test]
    async fn an_unknown_command_kills_the_session_for_an_unopened_stream() {
        let (client, mut server) = duplex(512);
        let session = SmuxSession::new(Box::new(client) as crate::BoxStream);
        // Command 9 is not smux v1; stream 99 was never opened.
        server
            .write_all(&encode_frame(9, 99, b"x"))
            .await
            .expect("unknown command");
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !session.is_dead() {
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("an unknown command must kill the session, open stream or not");
        assert!(session.open().is_err());
    }
}
