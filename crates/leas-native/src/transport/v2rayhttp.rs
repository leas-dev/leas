//! h2 transport ("v2rayhttp", sing-box `type: http`): a single HTTP/2
//! stream is the whole tunnel.
//!
//! The request body is the upload, the response body (200 required) the
//! download. Method defaults to PUT (v2fly-compatible); `:authority` = the
//! config `host` else `www.example.com`. ALPN `h2`. sing-box-only in modern
//! cores (xray-core removed the h2 transport in 26.x).
//!
//! h2-only: the sing-box no-TLS h1 arm is not reproducible with hyper (hyper
//! frames request bodies; sing-box's h1 server hijacks raw bytes) — deferred.
//!
//! Wire reference: `thirdparty/sing-box/transport/v2rayhttp/client.go`.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskCx, Poll};

use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;

use crate::BoxStream;
use crate::context::LinkContext;
use crate::error::{NativeError, timeouts};
use crate::transport::http::{IncomingReader, ReqBody, h2_client_with};

/// Write-side buffering cap before pushing into the upload pipe. The h2 DATA
/// frames flow continuously (no server-side chunk cap like xhttp packet-up);
/// this only bounds the local buffer while the pipe is wedged.
const MAX_PENDING: usize = 64 * 1024;

/// Normalize a path to start with `/`.
fn normalize_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

/// Resolve (method, authority, path) from the config — pure, unit-tested.
///
/// The v2rayhttp wire spec (sing-box `client.go` `dialHTTP2`): method
/// defaults to PUT; the `:authority` is the config `host`, else
/// `www.example.com`; the path is normalized to a leading `/`.
pub fn request_head(ctx: &LinkContext) -> Result<(String, String, String), NativeError> {
    let cfg = ctx
        .transport_http()
        .ok_or_else(|| NativeError::Config("http (v2rayhttp) transport config missing".into()))?;
    let method = cfg.method.as_deref().unwrap_or("PUT").to_string();
    let authority = super::host_or(cfg.host.as_deref(), "www.example.com").to_string();
    let path = cfg
        .path
        .as_deref()
        .map_or_else(|| "/".to_string(), normalize_path);
    Ok((method, authority, path))
}

/// Run the v2rayhttp transport: h2 handshake, one full-duplex stream.
///
/// The request body (a live [`ReqBody::channel`] pipe) is the upload; the
/// 200 response body is the download. The h2 crate emits the `:authority`
/// pseudo-header only from the URI's authority component — a bare-path URI
/// plus a `host` header yields no pseudo-header, and sing-box's server
/// validates `request.Host` (the authority) against its host list — so the
/// authority goes in the URI, not a `host` header.
pub async fn connect(ctx: &LinkContext, stream: BoxStream) -> Result<BoxStream, NativeError> {
    let (method, authority, path) = request_head(ctx)?;
    let mut sender = h2_client_with(stream, crate::transport::http::profile_for(ctx)).await?;
    let (tx, body) = ReqBody::channel();

    let uri = request_uri(&authority, &path)?;
    let req = http::Request::builder()
        .method(method.as_str())
        .uri(uri)
        .body(body)
        .map_err(|e| NativeError::Config(format!("v2rayhttp request build: {e}")))?;

    let limit = timeouts::TRANSPORT;
    let resp = tokio::time::timeout(limit, sender.send_request(req))
        .await
        .map_err(|_| NativeError::Timeout {
            step: "v2rayhttp request",
            limit,
        })?
        .map_err(|e| NativeError::Transport(format!("v2rayhttp request: {e}")))?;
    if resp.status() != http::StatusCode::OK {
        return Err(NativeError::TransportRejected {
            detail: format!("v2rayhttp: expected 200, got {}", resp.status()),
            status: resp.status().as_u16(),
        });
    }
    let reader = IncomingReader::new(resp.into_body());

    let (wt, wrx) = mpsc::channel::<Bytes>(4);
    tokio::spawn(forward_pipe(tx, wrx));
    Ok(Box::new(V2rayStream::new(reader, wt)))
}

/// Build the absolute h2 URI: the authority is a pseudo-header, and the path
/// is the ASCII request target (a configured space/Unicode byte is escaped).
fn request_uri(authority: &str, path: &str) -> Result<http::Uri, NativeError> {
    let target = super::request_target(path);
    http::Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(target.as_ref())
        .build()
        .map_err(|e| NativeError::Config(format!("v2rayhttp uri build: {e}")))
}

/// Forward tunnel writes into the request-body pipe.
///
/// `send_data` awaits pipe capacity (hyper drains it into h2 DATA frames),
/// so backpressure propagates without dropping bytes; `SendError` fires only
/// when the body is gone (stream reset) — the upload side is then broken.
async fn forward_pipe(
    mut pipe_tx: http_body_util::channel::Sender<Bytes>,
    mut wrx: mpsc::Receiver<Bytes>,
) {
    while let Some(b) = wrx.recv().await {
        if pipe_tx.send_data(b).await.is_err() {
            return;
        }
    }
}

/// An in-flight channel send (the channel was full when kicked) — a boxed
/// future keeps the type small.
type PendingSend = Pin<Box<dyn Future<Output = Result<(), ()>> + Send>>;

/// Full-duplex h2 stream: read side = the 200 response body (download);
/// write side = a buffered pipe into the request body (upload).
///
/// The write path mirrors [`crate::transport::xhttp::XhttpStream`]: accepted
/// bytes sit in `pending` until delivered — `poll_write` never returns
/// `WouldBlock` (the protocol write path treats it as fatal).
pub struct V2rayStream {
    reader: IncomingReader,
    /// Upload pipe sender. `None` after `poll_shutdown` dropped it: the
    /// forward task then sees EOF, drops the body's pipe sender, and hyper
    /// emits `END_STREAM`.
    tx: Option<mpsc::Sender<Bytes>>,
    /// Accepted-but-unsent bytes.
    pending: BytesMut,
    /// An in-flight channel send (the channel was full when kicked).
    flushing: Option<PendingSend>,
}

impl V2rayStream {
    #[must_use]
    pub fn new(reader: IncomingReader, tx: mpsc::Sender<Bytes>) -> Self {
        Self {
            reader,
            tx: Some(tx),
            pending: BytesMut::new(),
            flushing: None,
        }
    }

    /// Push `pending` into the channel. Returns `false` when the forward
    /// task has gone (channel closed) — the write side is then broken.
    fn kick(&mut self) -> bool {
        if self.pending.is_empty() {
            return true;
        }
        let bytes = std::mem::take(&mut self.pending).freeze();
        let Some(tx) = &self.tx else {
            return false; // shutdown: the upload side is finished
        };
        match tx.try_send(bytes) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(bytes)) => {
                let tx = tx.clone();
                self.flushing = Some(Box::pin(
                    async move { tx.send(bytes).await.map_err(|_| ()) },
                ));
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Drive the in-flight send to completion. `Pending` = the channel is
    /// still full — the caller must not accept more bytes.
    fn poll_flushing(&mut self, cx: &mut TaskCx<'_>) -> Poll<io::Result<()>> {
        while let Some(fut) = self.flushing.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => self.flushing = None,
                Poll::Ready(Err(())) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "v2rayhttp upload pipe closed",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncRead for V2rayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCx<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for V2rayStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Backpressure: an in-flight channel send must complete before we
        // accept more bytes (Pending = nothing consumed, per the AsyncWrite
        // contract — the protocol retries the write).
        match self.poll_flushing(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let take = buf
            .len()
            .min(MAX_PENDING.saturating_sub(self.pending.len()));
        self.pending.extend_from_slice(&buf[..take]);
        // Deliver on every write: `AsyncWriteExt::write_all` never calls
        // `poll_flush`, so flush-only delivery would strand bytes (ws.rs
        // and xhttp.rs mirror this write-through choice).
        if !self.kick() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "v2rayhttp upload pipe closed",
            )));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>) -> Poll<io::Result<()>> {
        if !self.kick() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "v2rayhttp upload pipe closed",
            )));
        }
        self.poll_flushing(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>) -> Poll<io::Result<()>> {
        // Issue 108, the `grpc.rs` shape: flush the tail, then drop the last
        // sender. `forward_pipe` sees the channel end, drops the body's pipe
        // sender, and hyper sends END_STREAM — a true upload half-close.
        // This was flush-only, so a target reading until EOF stalled to
        // `RELAY_IDLE` while the tunnel still looked healthy.
        //
        // Oracle-proven: `leas-oracles/tests/v2rayhttp_half_close.rs` is
        // GREEN against pinned sing-box 1.15.0-alpha.13 (vmess `type: http`,
        // the h2 single-stream transport — not `httpupgrade.rs`, which is a
        // separate raw-upgraded arm): the destination reaches EOF on the
        // client's half-close and its reply still crosses. The in-tree fake
        // (`tests::shutdown_ends_the_request_body`) additionally pins the
        // request-body END_STREAM at the body channel.
        //
        // Divergence, kept explicit: the XRAY-XHTTP arm cannot do this — its
        // server tears the tunnel down on the upload END_STREAM — so
        // `transport/xhttp.rs` keeps its flush-only no-op (its oracle row is
        // `#[ignore]`d with that evidence). The asymmetry is upstream, not a
        // choice of this file.
        if !self.kick() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "v2rayhttp upload pipe closed",
            )));
        }
        match self.poll_flushing(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        self.tx.take();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use leas_proto::proto_spec::ProtocolConfig;
    use leas_proto::proto_spec::endpoint::EndpointEssentials;
    use rstest::rstest;

    use crate::addr::{Host, TargetAddr};
    use crate::context::{LinkContext, NativeConnectParams};
    use crate::transport::v2rayhttp::{connect, request_head, request_uri};

    fn vless_http(method: Option<&str>, host: Option<&str>) -> ProtocolConfig {
        serde_json::from_value(serde_json::json!({
            "schema": "Vless",
            "uuid": "00000000-0000-0000-0000-000000000000",
            "transport": {
                "type": "http",
                "path": "/h2",
                "host": host,
                "method": method
            }
        }))
        .expect("config parses")
    }

    fn ctx_at(addr: std::net::SocketAddr, cfg: ProtocolConfig) -> LinkContext {
        LinkContext::new(
            NativeConnectParams::new(
                cfg,
                EndpointEssentials::new(addr.ip().to_string(), addr.port()),
                TargetAddr::new(Host::Domain("dest.test".into()), 80),
            ),
            TargetAddr::new(Host::Domain("dest.test".into()), 80),
        )
    }

    /// The request head: the defaults (PUT / `www.example.com`) and the
    /// per-transport overrides; the path is always the transport's `/h2`.
    #[rstest]
    #[case::defaults(None, None, "PUT", "www.example.com")]
    #[case::method_and_host_override(Some("POST"), Some("cdn.example"), "POST", "cdn.example")]
    #[case::empty_host_falls_back(Some("POST"), Some(""), "POST", "www.example.com")]
    fn request_head_method_and_authority(
        #[case] method: Option<&str>,
        #[case] host: Option<&str>,
        #[case] want_method: &str,
        #[case] want_authority: &str,
    ) {
        let addr: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let ctx = ctx_at(addr, vless_http(method, host));
        let (method, authority, path) = request_head(&ctx).unwrap();
        assert_eq!(method, want_method);
        assert_eq!(authority, want_authority);
        assert_eq!(path, "/h2");
    }

    #[test]
    fn request_uri_percent_encodes_the_path() {
        let uri = request_uri("cdn.example.com", "/a b/ü/sess").unwrap();
        assert_eq!(uri.path_and_query().unwrap().as_str(), "/a%20b/%C3%BC/sess");
        assert_eq!(uri.authority().unwrap().as_str(), "cdn.example.com");
    }

    /// Issue 108: `poll_shutdown` must end the request body (`END_STREAM`)
    /// while the client stream stays alive. The h2 fake records the body EOF
    /// and the payload; only the sender drop can have produced that EOF,
    /// because the tunnel is not dropped until after the assertion.
    #[tokio::test]
    async fn shutdown_ends_the_request_body() {
        use std::time::Duration;

        use tokio::io::AsyncWriteExt as _;

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io)
                .await
                .expect("h2 server handshake");
            let (req, mut respond) = conn.accept().await.expect("h2 accept").expect("h2 request");
            let handler = tokio::spawn(async move {
                let (_parts, mut body) = req.into_parts();
                let resp = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .body(())
                    .unwrap();
                let _send = respond.send_response(resp, false).expect("send response");
                let mut upload = Vec::new();
                while let Some(chunk) = body.data().await {
                    upload.extend_from_slice(&chunk.expect("upload data"));
                }
                eof_tx.send(upload).expect("eof signal");
            });
            let mut handler = handler;
            let done = loop {
                tokio::select! {
                    r = &mut handler => break Some(r),
                    next = conn.accept() => match next {
                        None | Some(Err(_)) => break None,
                        Some(Ok(_)) => {}
                    },
                }
            };
            drop(conn);
            match done {
                Some(r) => r.expect("h2 handler"),
                None => handler.await.expect("h2 handler"),
            }
        });

        let addr: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let ctx = ctx_at(addr, vless_http(Some("PUT"), Some("localhost")));
        let mut tunnel = connect(&ctx, Box::new(client_io))
            .await
            .expect("v2rayhttp connect");
        tunnel.write_all(b"hello").await.expect("write");
        tunnel.shutdown().await.expect("half-close");
        // The body EOF must arrive while the client stream is STILL alive.
        let upload = tokio::time::timeout(Duration::from_secs(2), eof_rx)
            .await
            .expect("request body must end on shutdown")
            .expect("eof signal");
        assert_eq!(upload, b"hello", "payload forwarded before END_STREAM");
        drop(tunnel);
        server.await.expect("server task");
    }

    #[test]
    fn path_normalizes_leading_slash() {
        let addr: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let cfg = serde_json::from_value(serde_json::json!({
            "schema": "Vless",
            "uuid": "00000000-0000-0000-0000-000000000000",
            "transport": { "type": "http", "path": "h2" }
        }))
        .unwrap();
        let ctx = ctx_at(addr, cfg);
        let (_, _, path) = request_head(&ctx).unwrap();
        assert_eq!(path, "/h2");
    }
}
