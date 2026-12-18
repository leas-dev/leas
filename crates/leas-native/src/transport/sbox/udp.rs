//! Datagram framing over an sbox UDP stream.
//!
//! The stream request carries `flags = UDP` and the association's destination;
//! every datagram is `[2B BE length][payload]` in both directions. The stream
//! has no per-packet address, so a send naming a different destination than
//! the association's is refused rather than silently mis-routed.

use std::io;
use std::net::SocketAddr;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

use crate::BoxStream;

/// Read one `[2B BE length][payload]` frame from `stream`.
///
/// `Ok(None)` is a clean close between datagrams. A stream that ends inside
/// the length prefix is a truncated frame, not a clean end: `read_exact`
/// cannot tell one written prefix byte from none (issue 132).
async fn recv_frame<S>(stream: &mut S) -> io::Result<Option<Bytes>>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut len = [0u8; 2];
    let mut got = 0;
    while got < 2 {
        match stream.read(&mut len[got..]).await {
            Ok(0) => {
                return if got == 0 {
                    Ok(None)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "sbox udp: stream ended inside a frame length",
                    ))
                };
            }
            Ok(n) => got += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    let len = usize::from(u16::from_be_bytes(len));
    if len == 0 {
        // An empty datagram is legal and is delivered as such (the
        // reference's `Read` returns it; the split reader agrees).
        return Ok(Some(Bytes::new()));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(Some(Bytes::from(payload)))
}

/// One sbox UDP association.
pub struct SboxUdpTunnel {
    stream: BoxStream,
    /// The association's destination, when the caller could resolve it. A
    /// datagram naming another destination is refused.
    session: Option<SocketAddr>,
    scratch: Vec<u8>,
}

impl SboxUdpTunnel {
    /// Wrap the UDP stream (`udp` flag already in its request).
    #[must_use]
    pub fn new(stream: BoxStream, session: Option<SocketAddr>) -> Self {
        Self {
            stream,
            session,
            scratch: Vec::new(),
        }
    }

    /// Send one datagram.
    ///
    /// # Errors
    ///
    /// A destination other than the association's, a payload over 65 535
    /// bytes, or a write failure.
    pub async fn send(&mut self, dest: Option<SocketAddr>, payload: &[u8]) -> io::Result<()> {
        if let (Some(session), Some(dest)) = (self.session, dest)
            && session != dest
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sbox udp: the association carries one destination; a different one cannot be framed",
            ));
        }
        let len = u16::try_from(payload.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "sbox udp: datagram exceeds 65535 bytes",
            )
        })?;
        self.scratch.clear();
        self.scratch.extend_from_slice(&len.to_be_bytes());
        self.scratch.extend_from_slice(payload);
        self.stream.write_all(&self.scratch).await
    }

    /// Receive one datagram; `Ok(None)` on a clean end-of-stream.
    ///
    /// # Errors
    ///
    /// A read failure or a truncated frame.
    pub async fn recv(&mut self) -> io::Result<Option<(Option<SocketAddr>, Bytes)>> {
        recv_frame(&mut self.stream)
            .await
            .map(|frame| frame.map(|payload| (None, payload)))
    }

    /// Split into a reader and a writer for concurrent relay halves.
    #[must_use]
    pub fn split(self) -> (SboxUdpReader, SboxUdpWriter) {
        let (r, w) = tokio::io::split(self.stream);
        (
            SboxUdpReader { stream: r },
            SboxUdpWriter {
                stream: w,
                session: self.session,
                scratch: Vec::new(),
            },
        )
    }
}

/// The read half of a split sbox UDP association.
pub struct SboxUdpReader {
    stream: ReadHalf<BoxStream>,
}

impl SboxUdpReader {
    /// Receive one datagram; `Ok(None)` on a clean end-of-stream.
    pub(crate) async fn recv(&mut self) -> io::Result<Option<(Option<SocketAddr>, Bytes)>> {
        recv_frame(&mut self.stream)
            .await
            .map(|frame| frame.map(|payload| (None, payload)))
    }
}

/// The write half of a split sbox UDP association.
pub struct SboxUdpWriter {
    stream: WriteHalf<BoxStream>,
    session: Option<SocketAddr>,
    scratch: Vec<u8>,
}

impl SboxUdpWriter {
    /// Send one datagram (same destination rule as the unsplit tunnel).
    pub(crate) async fn send(
        &mut self,
        dest: Option<SocketAddr>,
        payload: &[u8],
    ) -> io::Result<()> {
        if let (Some(session), Some(dest)) = (self.session, dest)
            && session != dest
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sbox udp: the association carries one destination; a different one cannot be framed",
            ));
        }
        let len = u16::try_from(payload.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "sbox udp: datagram exceeds 65535 bytes",
            )
        })?;
        self.scratch.clear();
        self.scratch.extend_from_slice(&len.to_be_bytes());
        self.scratch.extend_from_slice(payload);
        self.stream.write_all(&self.scratch).await
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn frames_datagrams_both_ways_and_refuses_a_foreign_destination() {
        let (client, mut peer) = duplex(1024);
        let session: SocketAddr = "127.0.0.1:53".parse().expect("addr");
        let mut tunnel = SboxUdpTunnel::new(Box::new(client), Some(session));
        tunnel.send(Some(session), b"query").await.expect("send");
        let mut wire = [0u8; 7];
        peer.read_exact(&mut wire).await.expect("wire");
        assert_eq!(&wire[..2], [0, 5], "BE16 length");
        assert_eq!(&wire[2..], b"query");

        let mut reply = vec![0u8, 5];
        reply.extend_from_slice(b"reply");
        peer.write_all(&reply).await.expect("reply");
        let (_, payload) = tunnel.recv().await.expect("recv").expect("one");
        assert_eq!(&payload[..], b"reply");

        let foreign: SocketAddr = "127.0.0.1:54".parse().expect("addr");
        assert!(
            tunnel.send(Some(foreign), b"x").await.is_err(),
            "the association carries one destination"
        );
    }

    #[tokio::test]
    async fn split_halves_relay_independently() {
        let (client, mut peer) = duplex(1024);
        let tunnel = SboxUdpTunnel::new(Box::new(client), None);
        let (mut reader, mut writer) = tunnel.split();
        writer.send(None, b"out").await.expect("send");
        let mut frame = [0u8; 5];
        peer.read_exact(&mut frame).await.expect("wire");
        peer.write_all(&[0, 2, b'o', b'k']).await.expect("reply");
        let (_, payload) = reader.recv().await.expect("recv").expect("one");
        assert_eq!(&payload[..], b"ok");
    }

    #[tokio::test]
    async fn a_clean_close_between_datagrams_is_none() {
        let (client, peer) = duplex(64);
        let mut tunnel = SboxUdpTunnel::new(Box::new(client), None);
        drop(peer);
        assert!(tunnel.recv().await.expect("clean close").is_none());
    }

    #[tokio::test]
    async fn a_stream_cut_inside_the_length_prefix_errors() {
        let (client, mut peer) = duplex(64);
        let mut tunnel = SboxUdpTunnel::new(Box::new(client), None);
        peer.write_all(&[0x00]).await.expect("one prefix byte");
        drop(peer);
        let error = tunnel
            .recv()
            .await
            .expect_err("a truncated prefix is not a clean close");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{error}");
    }

    #[tokio::test]
    async fn the_split_reader_also_rejects_a_truncated_length_prefix() {
        let (client, mut peer) = duplex(64);
        let tunnel = SboxUdpTunnel::new(Box::new(client), None);
        let (mut reader, _writer) = tunnel.split();
        peer.write_all(&[0x00]).await.expect("one prefix byte");
        drop(peer);
        let error = reader
            .recv()
            .await
            .expect_err("a truncated prefix is not a clean close");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{error}");
    }
}
