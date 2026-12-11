//! `h2mux`: one HTTP/2 connection, one `CONNECT` stream per session
//! (`h2mux.go` / `client_conn.go` at the pinned reference).
//!
//! The carrier already carries the sbox handshake (request + optional
//! padding); this layer speaks HTTP/2 over it. Each session opens a `CONNECT
//! https://localhost` stream, sends the stream request (`flags + addr`), and
//! peels the stream response (`status[+message]`) on the first read.
//!
//! Reference: `thirdparty/sing-mux@caf09fe` `h2mux.go`, `client_conn.go`,
//! `protocol.go`. The error-message length is a compaction/uvarint prefix
//! (`SagerNet/sing@v0.9.5` `common/varbin/slices.go`: `ReadSlice` =
//! `ReadUvarint` + that many elements), not a fixed-width length.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::protocol::{MAX_RESPONSE_MESSAGE, StreamRequest, StreamResponse};
use crate::BoxStream;
use crate::addr::TargetAddr;
use crate::error::{NativeError, timeouts};

/// The largest h2 DATA frame this client queues per write (matches the gRPC
/// transport's chunk).
const WRITE_CHUNK: usize = 16 * 1024;

/// Ceiling on the peel buffer while a response is incomplete — see the
/// matching constant in `stream.rs` (issue 058).
const PEEL_CEILING: usize = MAX_RESPONSE_MESSAGE + 16;

/// A live h2mux carrier.
pub struct H2Mux {
    send: h2::client::SendRequest<Bytes>,
}

impl H2Mux {
    /// Run the HTTP/2 handshake over `carrier` and drive the connection in the
    /// background for the carrier's lifetime.
    ///
    /// # Errors
    ///
    /// The h2 handshake failure or its timeout.
    pub async fn connect(carrier: BoxStream) -> Result<Self, NativeError> {
        let handshake = tokio::time::timeout(timeouts::TRANSPORT, h2::client::handshake(carrier))
            .await
            .map_err(|_| NativeError::Timeout {
                step: "sbox h2mux handshake",
                limit: timeouts::TRANSPORT,
            })?;
        let (send, connection) =
            handshake.map_err(|e| NativeError::Transport(format!("sbox h2mux: {e}")))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self { send })
    }

    /// Open one session to `target`.
    ///
    /// # Errors
    ///
    /// A broken sender (dead carrier) or a malformed request URI.
    pub fn open(&self, target: &TargetAddr) -> Result<BoxStream, NativeError> {
        self.open_with(target, false)
    }

    /// Open one session, optionally a UDP association (`flags = UDP`).
    ///
    /// # Errors
    ///
    /// A broken sender (dead carrier) or a malformed request URI.
    pub fn open_with(&self, target: &TargetAddr, udp: bool) -> Result<BoxStream, NativeError> {
        // CONNECT is authority-only (RFC 7540 §8.3): a `:scheme`/`:path` pair
        // makes strict servers reject the stream. `Uri` with an authority and
        // no path/scheme produces exactly that pseudo-header set.
        let authority = http::uri::Authority::from_static("localhost");
        let uri = http::Uri::builder()
            .authority(authority.clone())
            .build()
            .map_err(|e| NativeError::Transport(format!("sbox h2mux uri: {e}")))?;
        let request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(uri)
            .header(http::header::HOST, authority.as_str())
            .body(())
            .map_err(|e| NativeError::Transport(format!("sbox h2mux request: {e}")))?;
        let (response, send) = self
            .send
            .clone()
            .send_request(request, false)
            .map_err(|e| NativeError::Transport(format!("sbox h2mux open: {e}")))?;
        let mut prefix = Vec::with_capacity(8);
        StreamRequest {
            udp,
            packet_addr: false,
            target: target.clone(),
        }
        .encode(&mut prefix)
        .map_err(|e| NativeError::Config(format!("sbox stream request: {e}")))?;
        Ok(Box::new(H2Stream {
            send,
            response: Some(response),
            recv: None,
            prefix: Some(prefix),
            pending: Vec::new(),
            pending_take: 0,
            accepted: 0,
            peel: BytesMut::new(),
            peeled: false,
            ended: false,
            flush_wakers: Vec::new(),
        }))
    }
}

/// One h2mux session.
struct H2Stream {
    send: SendStream<Bytes>,
    /// Resolves to the `RecvStream` once the server answers 200.
    response: Option<h2::client::ResponseFuture>,
    recv: Option<RecvStream>,
    /// The stream request, prepended to the first payload write.
    prefix: Option<Vec<u8>>,
    /// A coalesced first frame (request + payload) waiting for h2 capacity.
    pending: Vec<u8>,
    /// Caller bytes inside `pending`, reported once the frame is sent.
    pending_take: usize,
    /// Caller bytes already on the wire but not yet reported: a read-path
    /// flush sent them, so the retried `poll_write` must report them (issue
    /// 103).
    accepted: usize,
    /// Bytes received from the body before the stream response was fully
    /// peeled.
    peel: BytesMut,
    peeled: bool,
    /// The `END_STREAM` body has been sent.
    ended: bool,
    /// Tasks parked waiting for the first frame to leave. h2 keeps one
    /// send-task waker per stream, so the read and write halves would steal it
    /// from each other; the flush owner wakes the other path itself.
    flush_wakers: Vec<Waker>,
}

impl H2Stream {
    /// Remember a task parked waiting for the first frame to leave.
    fn park_flush(&mut self, cx: &Context<'_>) {
        if !self.flush_wakers.iter().any(|w| w.will_wake(cx.waker())) {
            self.flush_wakers.push(cx.waker().clone());
        }
    }

    /// The first frame left (or failed): re-poll every task that parked on it,
    /// whichever half completed it.
    fn wake_flush(&mut self) {
        for waker in std::mem::take(&mut self.flush_wakers) {
            waker.wake();
        }
    }

    /// Peel the stream response from the body; EOF before a full response is
    /// a protocol error.
    fn poll_peel(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(response) = self.response.as_mut() {
                match Pin::new(response).poll(cx) {
                    Poll::Ready(Ok(response)) => {
                        if response.status() != http::StatusCode::OK {
                            return Poll::Ready(Err(io::Error::other(format!(
                                "sbox h2mux stream rejected: {}",
                                response.status()
                            ))));
                        }
                        self.recv = Some(response.into_body());
                        self.response = None;
                    }
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(io::Error::other(error)));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            match StreamResponse::decode(&self.peel) {
                Ok(Some((response, used))) => {
                    self.peel.advance(used);
                    self.peeled = true;
                    return match response {
                        StreamResponse::Ok => Poll::Ready(Ok(())),
                        StreamResponse::Error(message) => {
                            Poll::Ready(Err(io::Error::other(message)))
                        }
                    };
                }
                Ok(None) => {}
                Err(error) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)));
                }
            }
            if self.peel.len() >= PEEL_CEILING {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sbox h2mux stream response exceeds the buffer ceiling",
                )));
            }
            let Some(recv) = self.recv.as_mut() else {
                return Poll::Ready(Err(io::Error::other("sbox h2mux: no stream")));
            };
            match Pin::new(&mut *recv).poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    self.peel.extend_from_slice(&chunk);
                    let _ = recv.flow_control().release_capacity(len);
                }
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "sbox h2mux: body ended before the stream response",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Send the coalesced first frame, looping until h2 grants its full capacity.
fn flush_first_frame(stream: &mut H2Stream, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
    loop {
        let len = stream.pending.len();
        stream.send.reserve_capacity(len);
        match Pin::new(&mut stream.send).poll_capacity(cx) {
            Poll::Ready(Some(Ok(capacity))) if capacity >= len => {
                let frame = std::mem::take(&mut stream.pending);
                if let Err(error) = stream.send.send_data(Bytes::from(frame), false) {
                    stream.wake_flush();
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                let accepted = stream.pending_take;
                stream.pending_take = 0;
                stream.wake_flush();
                return Poll::Ready(Ok(accepted));
            }
            Poll::Ready(Some(Ok(_))) => {}
            Poll::Ready(Some(Err(error))) => {
                stream.wake_flush();
                return Poll::Ready(Err(io::Error::other(error)));
            }
            Poll::Ready(None) => {
                stream.wake_flush();
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "sbox h2mux send stream closed",
                )));
            }
            Poll::Pending => {
                stream.park_flush(cx);
                return Poll::Pending;
            }
        }
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // The server blocks on the stream request before it dials
        // (`thirdparty/sing-mux/server.go:120`), so a read-first protocol
        // (SSH, SMTP) needs the request out before we wait for its greeting.
        if !this.peeled && (this.prefix.is_some() || !this.pending.is_empty()) {
            if this.pending.is_empty()
                && let Some(frame) = this.prefix.take()
            {
                this.pending = frame;
            }
            match flush_first_frame(this, cx) {
                Poll::Ready(Ok(accepted)) => this.accepted += accepted,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !this.peeled {
            match this.poll_peel(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !this.peel.is_empty() {
            let take = this.peel.len().min(buf.remaining());
            buf.put_slice(&this.peel[..take]);
            this.peel.advance(take);
            return Poll::Ready(Ok(()));
        }
        let recv = this
            .recv
            .as_mut()
            .expect("recv present after the response peel");
        match Pin::new(&mut *recv).poll_data(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                let len = chunk.len();
                let take = len.min(buf.remaining());
                buf.put_slice(&chunk[..take]);
                if take < len {
                    this.peel.extend_from_slice(&chunk[take..]);
                }
                let _ = recv.flow_control().release_capacity(len);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Err(io::Error::other(error))),
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Faithful to the reference: the stream request and the first payload
        // leave in ONE DATA frame, coalesced before capacity is reserved.
        if !self.pending.is_empty() {
            match flush_first_frame(&mut self, cx) {
                // A read-path flush queued the request alone: no caller bytes
                // were accepted, so report nothing and fall through to write
                // `buf` (returning `Ok(0)` here is `WriteZero` to `write_all`).
                Poll::Ready(Ok(0)) => {}
                other => return other,
            }
        }
        if self.accepted > 0 {
            // A read-path flush already put these caller bytes on the wire.
            return Poll::Ready(Ok(std::mem::take(&mut self.accepted)));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(mut frame) = self.prefix.take() {
            let take = buf.len().min(WRITE_CHUNK);
            frame.extend_from_slice(&buf[..take]);
            self.pending = frame;
            self.pending_take = take;
            return flush_first_frame(&mut self, cx);
        }
        let requested = buf.len().min(WRITE_CHUNK);
        self.send.reserve_capacity(requested);
        let capacity = match Pin::new(&mut self.send).poll_capacity(cx) {
            Poll::Ready(Some(Ok(capacity))) => capacity,
            Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(io::Error::other(error))),
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "sbox h2mux send stream closed",
                )));
            }
            Poll::Pending => return Poll::Pending,
        };
        let take = requested.min(capacity);
        if take == 0 {
            return Poll::Pending;
        }
        if let Err(error) = self
            .send
            .send_data(Bytes::copy_from_slice(&buf[..take]), false)
        {
            return Poll::Ready(Err(io::Error::other(error)));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.ended {
            return Poll::Ready(Ok(()));
        }
        // A session that never wrote still owes the server its stream request:
        // send it (with any parked first payload) as the END_STREAM body.
        if self.pending.is_empty()
            && let Some(frame) = self.prefix.take()
        {
            self.pending = frame;
        }
        if self.pending.is_empty() {
            return match self.send.send_data(Bytes::new(), true) {
                Ok(()) => {
                    self.ended = true;
                    Poll::Ready(Ok(()))
                }
                Err(error) => Poll::Ready(Err(io::Error::other(error))),
            };
        }
        loop {
            let len = self.pending.len();
            self.send.reserve_capacity(len);
            match Pin::new(&mut self.send).poll_capacity(cx) {
                Poll::Ready(Some(Ok(capacity))) if capacity >= len => {
                    let body = Bytes::from(std::mem::take(&mut self.pending));
                    self.pending_take = 0;
                    self.accepted = 0;
                    let sent = self.send.send_data(body, true);
                    self.wake_flush();
                    return match sent {
                        Ok(()) => {
                            self.ended = true;
                            Poll::Ready(Ok(()))
                        }
                        Err(error) => Poll::Ready(Err(io::Error::other(error))),
                    };
                }
                Poll::Ready(Some(Ok(_))) => {}
                Poll::Ready(Some(Err(error))) => {
                    self.wake_flush();
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                Poll::Ready(None) => {
                    self.wake_flush();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "sbox h2mux send stream closed",
                    )));
                }
                Poll::Pending => {
                    self.park_flush(cx);
                    return Poll::Pending;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::any::Any;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::task::Poll;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    use super::*;
    use crate::addr::Host;

    fn target() -> TargetAddr {
        TargetAddr::new(Host::Domain("example.com".to_owned()), 443)
    }

    /// Send one DATA frame from the server side (h2 requires a capacity
    /// reservation first).
    async fn send_frame(send: &mut h2::SendStream<Bytes>, bytes: Bytes, end: bool) {
        if !bytes.is_empty() {
            send.reserve_capacity(bytes.len());
            std::future::poll_fn(|cx| match Pin::new(&mut *send).poll_capacity(cx) {
                Poll::Ready(Some(Ok(capacity))) if capacity >= bytes.len() => Poll::Ready(()),
                Poll::Ready(Some(Ok(capacity))) => {
                    panic!("server capacity {capacity} < {} bytes", bytes.len())
                }
                Poll::Ready(Some(Err(error))) => panic!("server capacity: {error}"),
                Poll::Ready(None) => panic!("server send stream closed"),
                Poll::Pending => Poll::Pending,
            })
            .await;
        }
        send.send_data(bytes, end).expect("server data");
    }

    /// One stream's handler: read the stream request, echo every payload
    /// chunk, end the body when the client half-closes.
    async fn handle(
        request: http::Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
        error: Option<&'static str>,
    ) {
        assert_eq!(request.method(), http::Method::CONNECT);
        let response = http::Response::builder()
            .status(http::StatusCode::OK)
            .body(())
            .expect("response");
        let mut send = respond.send_response(response, false).expect("200");
        let mut body = request.into_body();
        let mut first = true;
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("body chunk");
            let mut out = Vec::new();
            let payload = if first {
                first = false;
                let (stream_request, used) = StreamRequest::decode(&chunk).expect("stream request");
                assert_eq!(stream_request.target, target());
                if let Some(message) = error {
                    out.extend_from_slice(&StreamResponse::Error(message.to_owned()).encode());
                } else {
                    out.push(super::super::protocol::STATUS_SUCCESS);
                }
                &chunk[used..]
            } else {
                &chunk[..]
            };
            out.extend_from_slice(payload);
            send_frame(&mut send, Bytes::from(out), false).await;
        }
        send_frame(&mut send, Bytes::new(), true).await;
    }

    /// A minimal h2mux server: pump the connection (which is what delivers
    /// stream frames) and hand each accepted stream to [`handle`].
    async fn serve(io: DuplexStream, error: Option<&'static str>) {
        let mut conn = h2::server::handshake(io).await.expect("h2 server");
        while let Some(accepted) = conn.accept().await {
            let (request, respond) = accepted.expect("one request");
            tokio::spawn(handle(request, respond, error));
        }
    }

    #[tokio::test]
    async fn connect_open_and_round_trip_one_stream() {
        let (client, server) = duplex(1 << 20);
        let server = tokio::spawn(serve(server, None));
        let mux = H2Mux::connect(Box::new(client) as crate::BoxStream)
            .await
            .expect("connect");
        let mut stream = mux.open(&target()).expect("open");
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.write_all(b"hello"),
        )
        .await
        .expect("write timeout")
        .expect("write");
        tokio::time::timeout(std::time::Duration::from_secs(5), stream.shutdown())
            .await
            .expect("shutdown timeout")
            .expect("half-close");
        let mut got = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut got),
        )
        .await
        .expect("read timeout")
        .expect("read");
        assert_eq!(got, b"hello");
        server.abort();
    }

    #[tokio::test]
    async fn error_stream_response_surfaces_on_first_read() {
        let (client, server) = duplex(1 << 20);
        let server = tokio::spawn(serve(server, Some("no!")));
        let mux = H2Mux::connect(Box::new(client) as crate::BoxStream)
            .await
            .expect("connect");
        let mut stream = mux.open(&target()).expect("open");
        // The server may end the stream on the request frame; the payload
        // write racing that end is not what this test asserts.
        let _ = stream.write_all(b"x").await;
        let mut got = Vec::new();
        let error = stream.read_to_end(&mut got).await.expect_err("error");
        assert!(error.to_string().contains("no!"), "{error}");
        server.abort();
    }

    /// A read-first server: it only answers once it has read the stream
    /// request, which makes an unflushed request a hang (issue 103).
    async fn serve_request_first(io: DuplexStream, payload: &'static [u8]) {
        let mut conn = h2::server::handshake(io).await.expect("h2 server");
        while let Some(accepted) = conn.accept().await {
            let (request, respond) = accepted.expect("one request");
            tokio::spawn(handle_request_first(request, respond, payload));
        }
    }

    async fn handle_request_first(
        request: http::Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
        payload: &'static [u8],
    ) {
        let response = http::Response::builder()
            .status(http::StatusCode::OK)
            .body(())
            .expect("response");
        let mut send = respond.send_response(response, false).expect("200");
        let mut body = request.into_body();
        let chunk = body.data().await.expect("a chunk").expect("body");
        let (stream_request, _used) = StreamRequest::decode(&chunk).expect("stream request");
        assert_eq!(stream_request.target, target());
        let mut out = vec![super::super::protocol::STATUS_SUCCESS];
        out.extend_from_slice(payload);
        send_frame(&mut send, Bytes::from(out), true).await;
    }

    #[tokio::test]
    async fn a_read_first_session_sends_the_stream_request_unprompted() {
        let (client, server) = duplex(1 << 20);
        let server = tokio::spawn(serve_request_first(server, b"hi"));
        let mux = H2Mux::connect(Box::new(client) as crate::BoxStream)
            .await
            .expect("connect");
        let mut stream = mux.open(&target()).expect("open");
        let mut got = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut got),
        )
        .await
        .expect("a read-first session must not hang")
        .expect("read");
        assert_eq!(got, b"hi");
        server.abort();
    }

    #[tokio::test]
    async fn a_zero_write_close_sends_the_stream_request() {
        let (client, server) = duplex(1 << 20);
        let server = tokio::spawn(serve_request_first(server, b""));
        let mux = H2Mux::connect(Box::new(client) as crate::BoxStream)
            .await
            .expect("connect");
        let mut stream = mux.open(&target()).expect("open");
        tokio::time::timeout(std::time::Duration::from_secs(5), stream.shutdown())
            .await
            .expect("shutdown timeout")
            .expect("half-close");
        let mut got = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut got),
        )
        .await
        .expect("the server must have received the request")
        .expect("read");
        assert_eq!(got, [] as [u8; 0]);
        server.abort();
    }

    /// A waker that counts its wakes.
    struct CountWake(AtomicU32);

    impl std::task::Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// The read path queues the request alone (`pending_take == 0`); a later
    /// `poll_write` that completes that flush must not tell the caller zero
    /// bytes were taken — `write_all` turns `Ok(0)` into `WriteZero`.
    #[tokio::test]
    async fn a_prefix_only_flush_does_not_report_zero_to_the_writer() {
        let (client, server) = duplex(1 << 20);
        let server = tokio::spawn(serve(server, None));
        let mux = H2Mux::connect(Box::new(client) as crate::BoxStream)
            .await
            .expect("connect");
        let mut stream = mux.open(&target()).expect("open");
        {
            let any: &mut dyn Any = &mut *stream;
            let h2 = any.downcast_mut::<H2Stream>().expect("h2mux stream");
            // Exactly what the read-path flush leaves behind while parked: the
            // request queued and no caller bytes owed.
            let prefix = h2.prefix.take().expect("request");
            h2.pending = prefix;
            h2.pending_take = 0;
        }
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.write_all(b"hello"),
        )
        .await
        .expect("a prefix-only flush must not become WriteZero")
        .expect("write");
        stream.shutdown().await.expect("shutdown");
        let mut got = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut got),
        )
        .await
        .expect("read timeout")
        .expect("read");
        assert_eq!(got, b"hello");
        server.abort();
    }

    /// h2 keeps one send-task waker per stream, so a read-path flush would
    /// steal the writer's park (and vice versa). The completing path must wake
    /// every parked task itself.
    #[tokio::test]
    async fn a_flush_wakes_a_task_parked_by_the_other_path() {
        let (client, server) = duplex(1 << 20);
        let server = tokio::spawn(serve(server, None));
        let mux = H2Mux::connect(Box::new(client) as crate::BoxStream)
            .await
            .expect("connect");
        let mut stream = mux.open(&target()).expect("open");
        let any: &mut dyn Any = &mut *stream;
        let h2 = any.downcast_mut::<H2Stream>().expect("h2mux stream");

        // Open the stream and consume h2's capacity notification, leaving
        // `send_capacity_inc` clear: the next `poll_capacity` parks instead of
        // reporting the capacity it already holds. That is the state both
        // halves enter while the first frame is outstanding.
        let len = h2.prefix.as_ref().expect("request").len();
        let dummy = Waker::from(Arc::new(CountWake(AtomicU32::new(0))));
        let mut dummy_cx = Context::from_waker(&dummy);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                h2.send.reserve_capacity(len);
                match Pin::new(&mut h2.send).poll_capacity(&mut dummy_cx) {
                    Poll::Ready(Some(Ok(capacity))) => {
                        assert!(capacity >= len, "capacity {capacity}");
                        break;
                    }
                    Poll::Ready(Some(Err(error))) => {
                        panic!("capacity seeding failed: {error}");
                    }
                    Poll::Ready(None) => panic!("capacity seeding failed: stream closed"),
                    // The connection has not opened the stream yet.
                    Poll::Pending => tokio::time::sleep(std::time::Duration::from_millis(1)).await,
                }
            }
        })
        .await
        .expect("the stream never opened");
        // Drain any further notification (opening, settings) so the next poll
        // parks.
        loop {
            h2.send.reserve_capacity(len);
            match Pin::new(&mut h2.send).poll_capacity(&mut dummy_cx) {
                Poll::Ready(Some(Ok(_))) => {}
                Poll::Ready(Some(Err(error))) => panic!("capacity drain failed: {error}"),
                Poll::Ready(None) => panic!("capacity drain failed: stream closed"),
                Poll::Pending => break,
            }
        }
        let prefix = h2.prefix.take().expect("request");
        h2.pending = prefix;
        h2.pending_take = 0;

        let writer = Arc::new(CountWake(AtomicU32::new(0)));
        let reader = Arc::new(CountWake(AtomicU32::new(0)));
        let writer_waker = Waker::from(Arc::clone(&writer));
        let reader_waker = Waker::from(Arc::clone(&reader));
        let mut writer_cx = Context::from_waker(&writer_waker);
        let mut reader_cx = Context::from_waker(&reader_waker);
        assert!(
            Pin::new(&mut *h2)
                .poll_write(&mut writer_cx, b"hello")
                .is_pending(),
            "the writer must park on the first frame"
        );
        let mut scratch = [0u8; 64];
        let mut rb = ReadBuf::new(&mut scratch);
        assert!(
            Pin::new(&mut *h2)
                .poll_read(&mut reader_cx, &mut rb)
                .is_pending(),
            "the reader must park on the first frame"
        );

        // Capacity arrives: h2 wakes only the last parked task (the reader).
        h2.send.reserve_capacity(len + 1);
        assert_eq!(
            reader.0.load(Ordering::Acquire),
            1,
            "h2 wakes its stored send task"
        );
        assert_eq!(
            writer.0.load(Ordering::Acquire),
            0,
            "h2 does not know the writer's park"
        );

        // The reader's re-poll completes the flush; the writer parked by the
        // other path must be woken by that flush.
        let mut rb = ReadBuf::new(&mut scratch);
        assert!(
            Pin::new(&mut *h2)
                .poll_read(&mut reader_cx, &mut rb)
                .is_pending(),
            "waiting for the response"
        );
        assert_eq!(
            writer.0.load(Ordering::Acquire),
            1,
            "the flush must wake the task parked by the other path"
        );
        server.abort();
    }
}
