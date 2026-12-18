//! Real compio TCP/UDP operations exposed through own adapter types.

use std::io;
use std::net::SocketAddr;
use std::task::{Context, Poll};

use compio::net::{TcpListener, TcpStream, UdpSocket};

use super::AdapterError;
use super::buffer::{
    OwnedLease, RecvFromLease, SendToLease, read_into_lease, recv_from_lease, send_to_lease,
    shutdown_stream, write_from_lease,
};

/// Accepts TCP connections on the current shard runtime.
pub struct StreamListener {
    inner: TcpListener,
}

impl std::fmt::Debug for StreamListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("StreamListener").finish()
    }
}

impl StreamListener {
    /// Bind a TCP listener to `addr`.
    pub async fn bind(addr: SocketAddr) -> Result<Self, AdapterError> {
        let inner = TcpListener::bind(addr).await?;
        Ok(Self { inner })
    }

    /// Local bound address.
    pub fn local_addr(&self) -> Result<SocketAddr, AdapterError> {
        self.inner.local_addr().map_err(AdapterError::from)
    }

    /// Accept one connection.
    pub async fn accept(&self) -> Result<StreamConn, AdapterError> {
        let (inner, _peer) = self.inner.accept().await?;
        Ok(StreamConn { inner })
    }
}

/// Connected TCP stream adapter.
pub struct StreamConn {
    inner: TcpStream,
}

impl std::fmt::Debug for StreamConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamConn")
            .field("local", &self.inner.local_addr().ok())
            .field("peer", &self.inner.peer_addr().ok())
            .finish()
    }
}

impl StreamConn {
    /// Connect to a TCP peer.
    pub async fn connect(addr: SocketAddr) -> Result<Self, AdapterError> {
        let inner = TcpStream::connect(addr).await?;
        Ok(Self { inner })
    }

    /// Local socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, AdapterError> {
        self.inner.local_addr().map_err(AdapterError::from)
    }

    /// Peer socket address.
    pub fn peer_addr(&self) -> Result<SocketAddr, AdapterError> {
        self.inner.peer_addr().map_err(AdapterError::from)
    }

    /// Set `TCP_NODELAY`.
    pub fn set_nodelay(&self, enabled: bool) -> Result<(), AdapterError> {
        self.inner.set_nodelay(enabled).map_err(AdapterError::from)
    }

    /// Configure zero linger so the next close resets the connection.
    pub fn set_zero_linger(&self) -> Result<(), AdapterError> {
        self.inner.set_zero_linger().map_err(AdapterError::from)
    }

    /// Wait until the stream is readable without moving a pooled lease into
    /// the operation (safe to race against a deadline timer).
    pub async fn read_ready(&self) -> Result<(), AdapterError> {
        let poll = self.inner.to_poll_fd().map_err(AdapterError::from)?;
        poll.read_ready().await.map_err(AdapterError::from)
    }

    /// Create a persistent readiness poller for multi-connection shard loops.
    pub(crate) fn readiness(&self) -> Result<StreamReadiness, AdapterError> {
        let poll = self.inner.to_poll_fd().map_err(AdapterError::from)?;
        Ok(StreamReadiness {
            inner: Box::new(poll),
        })
    }

    /// Read into a pooled lease; the lease is returned exactly once.
    pub async fn read_from_lease(
        &mut self,
        lease: OwnedLease,
    ) -> (Result<usize, AdapterError>, OwnedLease) {
        read_into_lease(&mut self.inner, lease).await
    }

    /// Write `len` bytes from a pooled lease; the lease is returned once.
    pub async fn write_from_lease(
        &mut self,
        lease: OwnedLease,
        len: usize,
    ) -> (Result<usize, AdapterError>, OwnedLease) {
        write_from_lease(&mut self.inner, lease, len).await
    }

    /// Half-close the write side, sending FIN while keeping the read side.
    pub async fn shutdown_write(&mut self) -> Result<(), AdapterError> {
        shutdown_stream(&mut self.inner).await
    }

    /// Close the socket and wait for the runtime to release it.
    pub async fn close(self) -> Result<(), AdapterError> {
        self.inner.close().await.map_err(AdapterError::from)
    }

    /// Reset the connection with zero linger.
    pub async fn reset(self) -> Result<(), AdapterError> {
        self.inner.set_zero_linger().map_err(AdapterError::from)?;
        self.inner.close().await.map_err(AdapterError::from)
    }
}

/// Private readiness poller kept alive for each registered shard connection.
trait ReadinessPoller {
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

impl<T: compio::driver::AsFd + 'static> ReadinessPoller for compio::runtime::fd::PollFd<T> {
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Self::poll_read_ready(self, cx)
    }
}

/// Readiness handle stored by a [`super::shard::CompioShard`].
pub(crate) struct StreamReadiness {
    inner: Box<dyn ReadinessPoller>,
}

impl StreamReadiness {
    pub(crate) fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_read_ready(cx)
    }
}

/// UDP datagram socket adapter.
pub struct DatagramConn {
    inner: UdpSocket,
}

impl std::fmt::Debug for DatagramConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatagramConn")
            .field("local", &self.inner.local_addr().ok())
            .finish()
    }
}

impl DatagramConn {
    /// Bind a UDP socket to `addr`.
    pub async fn bind(addr: SocketAddr) -> Result<Self, AdapterError> {
        let inner = UdpSocket::bind(addr).await?;
        Ok(Self { inner })
    }

    /// Local bound address.
    pub fn local_addr(&self) -> Result<SocketAddr, AdapterError> {
        self.inner.local_addr().map_err(AdapterError::from)
    }

    /// Send one datagram from a pooled lease; the lease is returned once.
    pub async fn send_to_lease(
        &self,
        lease: OwnedLease,
        len: usize,
        peer: SocketAddr,
    ) -> (Result<usize, AdapterError>, OwnedLease) {
        send_to_lease(&self.inner, lease, len, peer).await
    }

    /// Receive one datagram into a pooled lease; the lease is returned once.
    pub async fn recv_from_lease(
        &self,
        lease: OwnedLease,
    ) -> (Result<(usize, SocketAddr), AdapterError>, OwnedLease) {
        recv_from_lease(&self.inner, lease).await
    }

    /// Close the socket and wait for runtime release.
    pub async fn close(self) -> Result<(), AdapterError> {
        self.inner.close().await.map_err(AdapterError::from)
    }
}

impl SendToLease for UdpSocket {
    async fn send_buffer(
        &self,
        buffer: Vec<u8>,
        peer: SocketAddr,
    ) -> compio::buf::BufResult<usize, Vec<u8>> {
        self.send_to(buffer, peer).await
    }
}

impl RecvFromLease for UdpSocket {
    async fn recv_buffer(
        &self,
        buffer: Vec<u8>,
    ) -> compio::buf::BufResult<(usize, SocketAddr), Vec<u8>> {
        self.recv_from(buffer).await
    }
}
