//! The per-stream request/response wrapper for sbox sessions that speak a raw
//! byte stream (`smux`, `yamux`).
//!
//! `h2mux` carries the same framing inside its own stream adapter; those two
//! protocols need it here: the stream request (`flags + addr`) is prepended to
//! the first payload write, and the stream response (`status[+message]`) is
//! peeled from the first read.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::protocol::{MAX_RESPONSE_MESSAGE, StreamResponse};

/// Ceiling on the peel buffer while a response is incomplete: the largest
/// legal response (status + uvarint + capped message) plus a little slack.
/// Defence in depth behind [`MAX_RESPONSE_MESSAGE`]: a peer that keeps the
/// decoder "short" with a never-ending uvarint cannot grow the buffer past
/// this (issue 058).
const PEEL_CEILING: usize = MAX_RESPONSE_MESSAGE + 16;

/// Wraps a session stream: response peel on the read side.
///
/// The write side is composed by the caller with
/// [`crate::protocol::first_flight::HeaderFirst`], which prepends the stream
/// request to the first payload write.
pub struct ResponsePeel<S> {
    inner: S,
    peel: BytesMut,
    peeled: bool,
}

impl<S> ResponsePeel<S> {
    /// Wrap `inner`.
    #[must_use]
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            peel: BytesMut::new(),
            peeled: false,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ResponsePeel<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.peeled {
            loop {
                match StreamResponse::decode(&this.peel) {
                    Ok(Some((response, used))) => {
                        this.peel.advance(used);
                        this.peeled = true;
                        match response {
                            StreamResponse::Ok => break,
                            StreamResponse::Error(message) => {
                                return Poll::Ready(Err(io::Error::other(message)));
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)));
                    }
                }
                if this.peel.len() >= PEEL_CEILING {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "sbox stream response exceeds the buffer ceiling",
                    )));
                }
                let mut scratch = [0u8; 512];
                let mut rb = ReadBuf::new(&mut scratch);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        let filled = rb.filled().len();
                        if filled == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "sbox stream ended before its response",
                            )));
                        }
                        this.peel.extend_from_slice(rb.filled());
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
        if !this.peel.is_empty() {
            let take = this.peel.len().min(buf.remaining());
            buf.put_slice(&this.peel[..take]);
            this.peel.advance(take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ResponsePeel<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn peels_the_response_then_passes_data_through() {
        let (client, mut peer) = duplex(1024);
        let mut stream = ResponsePeel::new(client);
        let mut frame = StreamResponse::Error("denied".to_owned()).encode();
        frame.extend_from_slice(b"tail");
        peer.write_all(&frame).await.expect("write");
        let mut got = Vec::new();
        let error = stream.read_to_end(&mut got).await.expect_err("error");
        assert!(error.to_string().contains("denied"), "{error}");
    }

    #[tokio::test]
    async fn ok_response_leaves_the_payload() {
        let (client, mut peer) = duplex(1024);
        let mut stream = ResponsePeel::new(client);
        let mut frame = vec![super::super::protocol::STATUS_SUCCESS];
        frame.extend_from_slice(b"payload");
        peer.write_all(&frame).await.expect("write");
        let mut got = [0u8; 7];
        stream.read_exact(&mut got).await.expect("read");
        assert_eq!(&got, b"payload");
    }

    #[tokio::test]
    async fn an_absurd_response_length_is_refused() {
        use super::super::protocol::STATUS_ERROR;

        let (client, mut peer) = duplex(1 << 20);
        let mut stream = ResponsePeel::new(client);
        let mut header = vec![STATUS_ERROR];
        // uvarint 1 << 40: the old decoder waited for a terabyte.
        header.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x20]);
        peer.write_all(&header).await.expect("header");
        let mut got = [0u8; 64];
        let error = stream.read(&mut got).await.expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    }

    #[tokio::test]
    async fn an_endless_varint_cannot_grow_the_peel() {
        use super::super::protocol::STATUS_ERROR;

        let (client, mut peer) = duplex(1 << 16);
        let mut stream = ResponsePeel::new(client);
        let mut header = vec![STATUS_ERROR];
        header.extend(std::iter::repeat_n(0x80, 8 * 1024));
        peer.write_all(&header).await.expect("header");
        let mut got = [0u8; 64];
        let error = stream.read(&mut got).await.expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    }
}
