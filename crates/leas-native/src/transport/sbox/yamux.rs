//! `yamux` (`hashicorp/yamux` v0.1.2, as `sing-mux` configures it).
//!
//! Wire (`spec.md`, `const.go`): a 12-byte big-endian header
//! `[version=0][type][flags][stream id][length]`, types
//! `Data=0`, `WindowUpdate=1`, `Ping=2`, `GoAway=3`, flags
//! `SYN=1`, `ACK=2`, `FIN=4`, `RST=8`.
//!
//! The client starts at stream id 1 and advances by 2. A stream opens with a
//! zero-delta `WindowUpdate` carrying SYN; each side starts with a 256 KiB
//! receive window, and a reader sends a `WindowUpdate` once it has consumed
//! half of that window. Control frames travel on the same ordered queue as
//! data, so a FIN can never overtake its payload.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use parking_lot::Mutex;

use super::{FrameSender, MAX_QUEUED_FRAMES};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

use crate::BoxStream;

/// Protocol version.
pub const VERSION: u8 = 0;
/// Data.
pub const TYPE_DATA: u8 = 0;
/// Window update.
pub const TYPE_WINDOW_UPDATE: u8 = 1;
/// Ping.
pub const TYPE_PING: u8 = 2;
/// Go away.
pub const TYPE_GO_AWAY: u8 = 3;

/// Open a stream.
pub const FLAG_SYN: u16 = 1;
/// Acknowledge an open.
pub const FLAG_ACK: u16 = 2;
/// Half-close.
pub const FLAG_FIN: u16 = 4;
/// Reset.
pub const FLAG_RST: u16 = 8;

/// `initialStreamWindow`.
pub const INITIAL_WINDOW: u32 = 256 * 1024;
/// A window update is sent after this much consumed data.
pub const WINDOW_UPDATE_AT: u32 = INITIAL_WINDOW / 2;
/// Header size.
pub const HEADER: usize = 12;
/// One data frame never exceeds this (caller buffers are 16–64 KiB).
const WRITE_CHUNK: usize = 32 * 1024;
/// A peer's declared DATA length is refused above this before allocating.
///
/// The cap is the window we grant (`INITIAL_WINDOW`): a correct peer may
/// send up to that much in one frame (issue 084); our own sends stay at
/// `WRITE_CHUNK`.
pub const MAX_FRAME: usize = INITIAL_WINDOW as usize;
/// Session-wide in-flight payload cap.
const MAX_INFLIGHT: usize = 4 * 1024 * 1024;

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

fn encode_frame_into(
    out: &mut Vec<u8>,
    kind: u8,
    flags: u16,
    sid: u32,
    length: u32,
    payload: &[u8],
) {
    out.clear();
    out.reserve(HEADER + payload.len());
    out.push(VERSION);
    out.push(kind);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(payload);
}

fn encode_pooled(
    frames: &Arc<Mutex<Vec<Vec<u8>>>>,
    kind: u8,
    flags: u16,
    sid: u32,
    length: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = take_frame(frames, HEADER + payload.len());
    encode_frame_into(&mut out, kind, flags, sid, length, payload);
    out
}

/// Encode one frame header, appending the payload when present.
#[must_use]
pub fn encode_frame(kind: u8, flags: u16, sid: u32, length: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame_into(&mut out, kind, flags, sid, length, payload);
    out
}

/// Decode a header into `(type, flags, stream id, length)`.
#[must_use]
pub const fn decode_header(header: &[u8; HEADER]) -> Option<(u8, u16, u32, u32)> {
    if header[0] != VERSION {
        return None;
    }
    let kind = header[1];
    let flags = u16::from_be_bytes([header[2], header[3]]);
    let sid = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let length = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    Some((kind, flags, sid, length))
}

/// One stream's receive buffer.
///
/// The session reader appends payloads and moves on (issue 105); the granted
/// `INITIAL_WINDOW` is the byte bound, so a consumer that stops reading stops
/// its own window without stalling the carrier.
struct RecvState {
    chunks: VecDeque<Bytes>,
    buffered: usize,
    eof: bool,
    error: Option<io::Error>,
    waker: Option<Waker>,
}

impl RecvState {
    const fn new() -> Self {
        Self {
            chunks: VecDeque::new(),
            buffered: 0,
            eof: false,
            error: None,
            waker: None,
        }
    }

    fn wake(&mut self) {
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    fn deliver(&mut self, payload: Bytes) {
        self.buffered += payload.len();
        self.chunks.push_back(payload);
        self.wake();
    }

    fn end(&mut self) {
        self.eof = true;
        self.wake();
    }

    fn fail(&mut self, error: io::Error) {
        if self.error.is_none() {
            self.error = Some(error);
        }
        self.wake();
    }
}

/// The outcome of a send-window reservation.
enum Credit {
    /// Bytes granted.
    Bytes(usize),
    /// No credit: the waker is parked until an update or a reset.
    Wait,
    /// The stream was reset (or the session closed).
    Closed,
}

/// Per-stream send-window credit plus a waker for a blocked writer.
struct Window {
    credit: Mutex<(u32, Option<Waker>, bool)>,
}

impl Window {
    const fn new() -> Self {
        Self {
            credit: Mutex::new((INITIAL_WINDOW, None, false)),
        }
    }

    fn take(&self, want: usize, cx: &Context<'_>) -> Credit {
        let mut credit = self.credit.lock();
        let taken = match (credit.2, credit.0) {
            (true, _) => Credit::Closed,
            (false, 0) => {
                credit.1 = Some(cx.waker().clone());
                Credit::Wait
            }
            (false, _) => {
                let take = want.min(usize::try_from(credit.0).unwrap_or(usize::MAX));
                credit.0 -= u32::try_from(take).expect("take ≤ credit");
                Credit::Bytes(take)
            }
        };
        drop(credit);
        taken
    }

    fn add(&self, delta: u32) {
        let waker = {
            let mut credit = self.credit.lock();
            credit.0 = credit.0.saturating_add(delta);
            credit.1.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn close(&self) {
        let waker = {
            let mut credit = self.credit.lock();
            credit.2 = true;
            credit.1.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// In-flight payload accounting (shared by the session's streams).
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

    /// Reserve `n` bytes, parking the caller when the cap is reached.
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

#[derive(Clone)]
struct StreamEntry {
    recv: Arc<Mutex<RecvState>>,
    window: Arc<Window>,
}

/// A live yamux session.
pub struct YamuxSession {
    tx: FrameSender,
    streams: Arc<Mutex<HashMap<u32, StreamEntry>>>,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    next_id: AtomicU32,
    inflight: Arc<Inflight>,
    dead: Arc<AtomicBool>,
    /// Fires when the session handle is dropped: the reader exits and releases
    /// its half (idle carriers must not keep the transport alive).
    #[allow(dead_code)] // held so dropping the session closes the reader
    close: tokio::sync::watch::Sender<bool>,
}

impl YamuxSession {
    /// Split the carrier into reader/writer tasks.
    #[must_use]
    pub fn new(carrier: BoxStream) -> Self {
        let (mut read_half, mut write_half) = tokio::io::split(carrier);
        let (raw_tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let frames = Arc::new(Mutex::new(Vec::new()));
        let streams = Arc::new(Mutex::new(HashMap::<u32, StreamEntry>::new()));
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
                let is_data = frame[1] == TYPE_DATA;
                let len = if is_data {
                    usize::try_from(u32::from_be_bytes([
                        frame[8], frame[9], frame[10], frame[11],
                    ]))
                    .unwrap_or(0)
                } else {
                    0
                };
                if let Err(error) = write_half.write_all(&frame).await {
                    recycle_frame(&write_frames, frame);
                    tracing::debug!(%error, "sbox yamux writer stopped");
                    break;
                }
                if is_data {
                    write_inflight.release(len);
                }
                recycle_frame(&write_frames, frame);
            }
            write_inflight.kill();
            let _ = write_half.shutdown().await;
        });

        let reader_tx = tx.clone();
        let read_frames = Arc::clone(&frames);
        let read_streams = Arc::clone(&streams);
        let read_dead = Arc::clone(&dead);
        tokio::spawn(async move {
            let mut header = [0u8; HEADER];
            let mut close_rx = close_rx;
            loop {
                tokio::select! {
                    _ = close_rx.changed() => break,
                    read = read_half.read_exact(&mut header) => {
                        if let Err(error) = read {
                            tracing::debug!(%error, "sbox yamux reader stopped");
                            break;
                        }
                    }
                }
                let Some((kind, flags, sid, length)) = decode_header(&header) else {
                    break;
                };
                match kind {
                    TYPE_PING => {
                        // Echo, per spec: same id/length with ACK.
                        let _ = reader_tx.send(encode_pooled(
                            &read_frames,
                            TYPE_PING,
                            FLAG_ACK,
                            sid,
                            length,
                            &[],
                        ));
                    }
                    TYPE_WINDOW_UPDATE => {
                        let entry = {
                            let streams = read_streams.lock();
                            streams.get(&sid).cloned()
                        };
                        if let Some(entry) = entry {
                            if flags & FLAG_RST != 0 {
                                entry.window.close();
                                entry
                                    .recv
                                    .lock()
                                    .fail(io::Error::other("sbox yamux stream reset"));
                                continue;
                            }
                            if flags & FLAG_FIN != 0 {
                                entry.recv.lock().end();
                            } else if length > 0 {
                                entry.window.add(length);
                            }
                        }
                    }
                    TYPE_DATA => {
                        // The session is length-prefixed and a peer is granted a
                        // 256 KiB window, so one legal DATA frame may reach
                        // `MAX_FRAME`. Refuse before allocating: an over-cap
                        // length cannot be resynchronised.
                        let Ok(len) = usize::try_from(length) else {
                            break;
                        };
                        if len > MAX_FRAME {
                            tracing::debug!(len, "sbox yamux frame over the cap");
                            break;
                        }
                        let mut payload = vec![0u8; len];
                        if !payload.is_empty() {
                            tokio::select! {
                                _ = close_rx.changed() => break,
                                read = read_half.read_exact(&mut payload) => {
                                    if read.is_err() { break; }
                                }
                            }
                        }
                        let entry = {
                            let streams = read_streams.lock();
                            streams.get(&sid).cloned()
                        };
                        let Some(entry) = entry else {
                            // A SYN from the server (we are a client): reset it.
                            if flags & FLAG_SYN != 0 {
                                let _ = reader_tx.send(encode_pooled(
                                    &read_frames,
                                    TYPE_WINDOW_UPDATE,
                                    FLAG_RST,
                                    sid,
                                    0,
                                    &[],
                                ));
                            }
                            continue;
                        };
                        if flags & FLAG_SYN != 0 {
                            // Server-initiated stream on a client session.
                            entry.window.close();
                            let _ = reader_tx.send(encode_pooled(
                                &read_frames,
                                TYPE_WINDOW_UPDATE,
                                FLAG_RST,
                                sid,
                                0,
                                &[],
                            ));
                            continue;
                        }
                        if flags & FLAG_RST != 0 {
                            entry.window.close();
                            entry
                                .recv
                                .lock()
                                .fail(io::Error::other("sbox yamux stream reset"));
                            continue;
                        }
                        {
                            let mut recv = entry.recv.lock();
                            // The peer may send at most the window we granted;
                            // more means it ignored the credit, and the stream
                            // buffer (the only bound on the reader) is gone.
                            if recv.buffered + payload.len() > MAX_FRAME {
                                tracing::debug!(
                                    buffered = recv.buffered,
                                    len = payload.len(),
                                    "sbox yamux peer overran the granted window"
                                );
                                break;
                            }
                            if !payload.is_empty() {
                                recv.deliver(Bytes::from(payload));
                            }
                        }
                        if flags & FLAG_FIN != 0 {
                            entry.recv.lock().end();
                        }
                    }
                    _ => break,
                }
            }
            read_dead.store(true, Ordering::Release);
            let streams = read_streams.lock();
            for entry in streams.values() {
                entry.window.close();
                entry
                    .recv
                    .lock()
                    .fail(io::Error::other("sbox yamux session closed"));
            }
        });

        Self {
            tx,
            streams,
            frames,
            next_id: AtomicU32::new(1),
            inflight,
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
    /// A dead session or an exhausted id space.
    pub fn open(&self) -> io::Result<YamuxStream> {
        if self.is_dead() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sbox yamux session is closed",
            ));
        }
        let id = self.next_id.fetch_add(2, Ordering::Relaxed);
        if id == 0 || id >= u32::MAX - 1 {
            return Err(io::Error::other("sbox yamux stream ids exhausted"));
        }
        let recv = Arc::new(Mutex::new(RecvState::new()));
        let window = Arc::new(Window::new());
        self.streams.lock().insert(
            id,
            StreamEntry {
                recv: Arc::clone(&recv),
                window: Arc::clone(&window),
            },
        );
        // A zero-delta window update carrying SYN opens the stream.
        if self
            .tx
            .send(encode_pooled(
                &self.frames,
                TYPE_WINDOW_UPDATE,
                FLAG_SYN,
                id,
                0,
                &[],
            ))
            .is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sbox yamux session is closed",
            ));
        }
        Ok(YamuxStream {
            id,
            recv,
            tx: self.tx.clone(),
            streams: Arc::clone(&self.streams),
            frames: Arc::clone(&self.frames),
            window,
            inflight: Arc::clone(&self.inflight),
            fin_sent: false,
            consumed: 0,
        })
    }
}

impl Drop for YamuxSession {
    fn drop(&mut self) {
        let _ = self.close.send(true);
    }
}

/// One yamux stream.
pub struct YamuxStream {
    id: u32,
    recv: Arc<Mutex<RecvState>>,
    tx: FrameSender,
    streams: Arc<Mutex<HashMap<u32, StreamEntry>>>,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    window: Arc<Window>,
    inflight: Arc<Inflight>,
    fin_sent: bool,
    /// Bytes handed to the caller since the last window update.
    consumed: u32,
}

impl Drop for YamuxStream {
    fn drop(&mut self) {
        if !self.fin_sent {
            let _ = self.tx.send(encode_pooled(
                &self.frames,
                TYPE_WINDOW_UPDATE,
                FLAG_FIN,
                self.id,
                0,
                &[],
            ));
        }
        self.window.close();
        self.streams.lock().remove(&self.id);
    }
}

impl YamuxStream {
    /// Advertise consumed bytes so the peer's send window grows.
    fn credit_consumed(&mut self, bytes: u32) {
        self.consumed = self.consumed.saturating_add(bytes);
        if self.consumed >= WINDOW_UPDATE_AT {
            let delta = self.consumed;
            self.consumed = 0;
            let _ = self.tx.send(encode_pooled(
                &self.frames,
                TYPE_WINDOW_UPDATE,
                0,
                self.id,
                delta,
                &[],
            ));
        }
    }
}

impl AsyncRead for YamuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut recv = self.recv.lock();
        if let Some(front) = recv.chunks.pop_front() {
            let take = front.len().min(buf.remaining());
            buf.put_slice(&front[..take]);
            recv.buffered -= take;
            if take < front.len() {
                recv.chunks.push_front(front.slice(take..));
            }
            drop(recv);
            let take = u32::try_from(take).unwrap_or(u32::MAX);
            self.credit_consumed(take);
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = recv.error.take()
            && !recv.eof
        {
            return Poll::Ready(Err(error));
        }
        if recv.eof {
            return Poll::Ready(Ok(()));
        }
        recv.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for YamuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.tx.is_dead() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sbox yamux session is closed",
            )));
        }
        let want = buf.len().min(WRITE_CHUNK);
        let take = match self.window.take(want, cx) {
            Credit::Bytes(take) => take,
            Credit::Wait => return Poll::Pending,
            Credit::Closed => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "sbox yamux stream was reset",
                )));
            }
        };
        match self.inflight.try_add(take, cx) {
            Reservation::Added => {}
            Reservation::Wait => {
                self.window.add(u32::try_from(take).expect("take ≤ credit"));
                return Poll::Pending;
            }
            Reservation::Dead => {
                self.window.add(u32::try_from(take).expect("take ≤ credit"));
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "sbox yamux writer stopped",
                )));
            }
        }
        if self
            .tx
            .send(encode_pooled(
                &self.frames,
                TYPE_DATA,
                0,
                self.id,
                u32::try_from(take).expect("take ≤ 32 KiB"),
                &buf[..take],
            ))
            .is_err()
        {
            self.inflight.release(take);
            self.window.add(u32::try_from(take).expect("take ≤ credit"));
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sbox yamux session is closed",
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
            let _ = self.tx.send(encode_pooled(
                &self.frames,
                TYPE_WINDOW_UPDATE,
                FLAG_FIN,
                self.id,
                0,
                &[],
            ));
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    use super::*;

    #[test]
    fn header_is_big_endian_and_ordered() {
        let frame = encode_frame(TYPE_DATA, FLAG_SYN | FLAG_FIN, 3, 2, b"hi");
        assert_eq!(frame, vec![0, 0, 0, 5, 0, 0, 0, 3, 0, 0, 0, 2, b'h', b'i']);
        let header: [u8; HEADER] = frame[..HEADER].try_into().expect("header");
        assert_eq!(
            decode_header(&header),
            Some((TYPE_DATA, FLAG_SYN | FLAG_FIN, 3, 2))
        );
    }

    /// A minimal yamux server: ACK opens, echo data, answer FIN, count window
    /// updates.
    async fn serve(mut io: DuplexStream, updates: Arc<AtomicU32>) {
        loop {
            let mut header = [0u8; HEADER];
            if io.read_exact(&mut header).await.is_err() {
                return;
            }
            let Some((kind, flags, sid, length)) = decode_header(&header) else {
                return;
            };
            let len = usize::try_from(length).unwrap_or(usize::MAX);
            if kind == TYPE_DATA && len > MAX_FRAME {
                return;
            }
            let mut payload = vec![0u8; len];
            if kind == TYPE_DATA
                && !payload.is_empty()
                && io.read_exact(&mut payload).await.is_err()
            {
                return;
            }
            match kind {
                TYPE_WINDOW_UPDATE => {
                    if flags & FLAG_SYN != 0 {
                        let _ = io
                            .write_all(&encode_frame(TYPE_WINDOW_UPDATE, FLAG_ACK, sid, 0, &[]))
                            .await;
                    } else if flags & FLAG_FIN != 0 {
                        let _ = io
                            .write_all(&encode_frame(TYPE_WINDOW_UPDATE, FLAG_FIN, sid, 0, &[]))
                            .await;
                        return;
                    } else if length > 0 {
                        updates.fetch_add(length, Ordering::AcqRel);
                    }
                }
                TYPE_DATA => {
                    if io
                        .write_all(&encode_frame(TYPE_DATA, 0, sid, length, &payload))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                TYPE_PING => {
                    if io
                        .write_all(&encode_frame(TYPE_PING, FLAG_ACK, 0, length, &[]))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                _ => return,
            }
        }
    }

    #[tokio::test]
    async fn stream_round_trip_through_an_echo_peer() {
        let (client, server) = duplex(1 << 20);
        let updates = Arc::new(AtomicU32::new(0));
        let server = tokio::spawn(serve(server, Arc::clone(&updates)));
        let session = YamuxSession::new(Box::new(client) as crate::BoxStream);
        let mut stream = session.open().expect("open");
        stream.write_all(b"hello").await.expect("write");
        stream.shutdown().await.expect("half-close");
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.expect("read");
        assert_eq!(got, b"hello");
        let _ = server.await;
    }

    #[tokio::test]
    async fn a_declared_frame_length_over_the_cap_kills_the_carrier() {
        let (client, mut server) = duplex(1 << 16);
        let session = YamuxSession::new(Box::new(client) as crate::BoxStream);
        // 4 GiB declared by a 12-byte header: the reader must refuse it before
        // allocating, not block in `read_exact` on the allocation.
        server
            .write_all(&encode_frame(TYPE_DATA, 0, 1, u32::MAX, b""))
            .await
            .expect("header");
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !session.is_dead() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("an over-cap frame must kill the carrier");
    }

    #[tokio::test]
    async fn a_frame_for_an_unknown_stream_is_consumed_and_dropped() {
        let (client, mut server) = duplex(1 << 16);
        let session = YamuxSession::new(Box::new(client) as crate::BoxStream);
        let mut stream = session.open().expect("open");
        // The session's SYN (the writer task sends it asynchronously).
        let mut syn = [0u8; HEADER];
        server.read_exact(&mut syn).await.expect("syn");

        // A frame no stream owns, then a valid one: the session is
        // length-prefixed, so the unknown payload must be consumed, not skipped.
        server
            .write_all(&encode_frame(TYPE_DATA, 0, 99, 4, b"junk"))
            .await
            .expect("unknown stream");
        server
            .write_all(&encode_frame(TYPE_DATA, 0, 1, 5, b"hello"))
            .await
            .expect("data");
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).await.expect("read");
        assert_eq!(&got, b"hello");
    }

    #[tokio::test]
    async fn a_single_data_frame_over_32_kib_is_delivered() {
        // Issue 084: the peer may legally send up to the 256 KiB window we
        // grant in ONE frame; the receive cap must not kill the carrier at 32 KiB.
        let (client, mut server) = duplex(1 << 21);
        let session = YamuxSession::new(Box::new(client) as crate::BoxStream);
        let mut stream = session.open().expect("open");
        tokio::spawn(async move {
            let mut header = [0u8; HEADER];
            server.read_exact(&mut header).await.expect("syn");
            let payload = vec![9u8; 100 * 1024];
            server
                .write_all(&encode_frame(
                    TYPE_DATA,
                    0,
                    1,
                    u32::try_from(payload.len()).expect("len"),
                    &payload,
                ))
                .await
                .expect("data");
        });
        let mut got = vec![0u8; 100 * 1024];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_exact(&mut got),
        )
        .await
        .expect("100 KiB single frame must be delivered, not kill the carrier")
        .expect("read all");
        assert!(got.iter().all(|byte| *byte == 9));
    }

    #[tokio::test]
    async fn first_stream_ids_are_odd() {
        let (client, _server) = duplex(512);
        let session = YamuxSession::new(Box::new(client) as crate::BoxStream);
        assert_eq!(session.open().expect("first").id, 1);
        assert_eq!(session.open().expect("second").id, 3);
    }

    #[tokio::test]
    async fn a_reader_sends_a_window_update_after_consuming_half() {
        // The peer sends 200 KiB; the client reads it and must advertise the
        // consumed credit back.
        let (client, mut server) = duplex(1 << 21);
        let session = YamuxSession::new(Box::new(client) as crate::BoxStream);
        let mut stream = session.open().expect("open");
        // Accept the SYN locally (the test peer is the writer below).
        tokio::spawn(async move {
            let mut header = [0u8; HEADER];
            server.read_exact(&mut header).await.expect("syn");
            let mut left = 200 * 1024;
            while left > 0 {
                let n = left.min(MAX_FRAME);
                server
                    .write_all(&encode_frame(
                        TYPE_DATA,
                        0,
                        1,
                        u32::try_from(n).expect("chunk ≤ MAX_FRAME"),
                        &vec![7u8; n],
                    ))
                    .await
                    .expect("data");
                left -= n;
            }
            // Read the client's window update.
            let mut update = [0u8; HEADER];
            server.read_exact(&mut update).await.expect("update");
            let (kind, _flags, _sid, delta) = decode_header(&update).expect("update header");
            assert_eq!(kind, TYPE_WINDOW_UPDATE);
            assert!(delta >= WINDOW_UPDATE_AT, "delta {delta}");
        });
        let mut got = vec![0u8; 200 * 1024];
        stream.read_exact(&mut got).await.expect("read all");
        assert!(got.iter().all(|byte| *byte == 7));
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
        // A drained frame's release must not subtract from the zeroed counter.
        inflight.release(MAX_INFLIGHT);
        assert_eq!(inflight.state.lock().bytes, 0);
        assert!(matches!(inflight.try_add(1, &ca), Reservation::Dead));
    }

    #[tokio::test]
    async fn a_stalled_consumer_does_not_stall_another_stream_or_teardown() {
        let (client, mut server) = duplex(1 << 20);
        let session = YamuxSession::new(Box::new(client) as crate::BoxStream);
        let _slow = session.open().expect("slow");
        let mut fast = session.open().expect("fast");
        // Consume both SYNs, then fill the slow stream's receive buffer.
        let mut syn = [0u8; HEADER];
        server.read_exact(&mut syn).await.expect("syn");
        server.read_exact(&mut syn).await.expect("syn");
        for _ in 0..20 {
            server
                .write_all(&encode_frame(
                    TYPE_DATA,
                    0,
                    1,
                    8 * 1024,
                    &vec![1u8; 8 * 1024],
                ))
                .await
                .expect("slow stream data");
        }
        let buffered = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let entry = {
                    let streams = session.streams.lock();
                    streams.get(&1).expect("stream 1").clone()
                };
                let buffered = entry.recv.lock().buffered;
                if buffered == 20 * 8 * 1024 {
                    break buffered;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the reader must buffer, not park");
        assert!(buffered <= INITIAL_WINDOW as usize, "buffer {buffered}");
        server
            .write_all(&encode_frame(TYPE_DATA, 0, 3, 4, b"fast"))
            .await
            .expect("fast stream data");
        let mut got = [0u8; 4];
        tokio::time::timeout(std::time::Duration::from_secs(2), fast.read_exact(&mut got))
            .await
            .expect("a stalled stream must not stall another")
            .expect("read");
        assert_eq!(&got, b"fast");
        drop(server);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !session.is_dead() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("carrier teardown must not wait for the stalled consumer");
    }

    #[tokio::test]
    async fn a_reset_stream_errors_a_parked_writer() {
        let (client, mut server) = duplex(1 << 20);
        let session = YamuxSession::new(Box::new(client) as crate::BoxStream);
        let mut stream = session.open().expect("open");
        let mut syn = [0u8; HEADER];
        server.read_exact(&mut syn).await.expect("syn");
        // Spend the whole granted window: the next write must park.
        stream
            .write_all(&vec![3u8; INITIAL_WINDOW as usize])
            .await
            .expect("window-sized write");
        server
            .write_all(&encode_frame(TYPE_WINDOW_UPDATE, FLAG_RST, 1, 0, &[]))
            .await
            .expect("reset");
        let error = tokio::time::timeout(std::time::Duration::from_secs(2), stream.write_all(b"x"))
            .await
            .expect("a reset stream must not park its writer")
            .expect_err("write after reset");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "{error}");
    }
}
