//! Real compio TCP/UDP operations exposed through own adapter types.

use std::io;
use std::net::SocketAddr;
use std::task::{Context, Poll};
use std::time::Duration;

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
        Ok(StreamConn { inner: Some(inner) })
    }
}

/// Connected TCP stream adapter.
pub struct StreamConn {
    inner: Option<TcpStream>,
}

impl std::fmt::Debug for StreamConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let local = self
            .inner
            .as_ref()
            .and_then(|inner| inner.local_addr().ok());
        let peer = self.inner.as_ref().and_then(|inner| inner.peer_addr().ok());
        f.debug_struct("StreamConn")
            .field("local", &local)
            .field("peer", &peer)
            .finish()
    }
}

impl StreamConn {
    fn inner_ref(&self) -> Result<&TcpStream, AdapterError> {
        self.inner.as_ref().ok_or(AdapterError::Closed)
    }

    fn inner_mut(&mut self) -> Result<&mut TcpStream, AdapterError> {
        self.inner.as_mut().ok_or(AdapterError::Closed)
    }

    /// Connect to a TCP peer.
    pub async fn connect(addr: SocketAddr) -> Result<Self, AdapterError> {
        let inner = TcpStream::connect(addr).await?;
        Ok(Self { inner: Some(inner) })
    }

    /// Local socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, AdapterError> {
        self.inner_ref()?.local_addr().map_err(AdapterError::from)
    }

    /// Peer socket address.
    pub fn peer_addr(&self) -> Result<SocketAddr, AdapterError> {
        self.inner_ref()?.peer_addr().map_err(AdapterError::from)
    }

    /// Set `TCP_NODELAY`.
    pub fn set_nodelay(&self, enabled: bool) -> Result<(), AdapterError> {
        self.inner_ref()?
            .set_nodelay(enabled)
            .map_err(AdapterError::from)
    }

    /// Configure zero linger so the next close resets the connection.
    pub fn set_zero_linger(&self) -> Result<(), AdapterError> {
        self.inner_ref()?
            .set_zero_linger()
            .map_err(AdapterError::from)
    }

    /// Wait until the stream is readable without moving a pooled lease into
    /// the operation (safe to race against a deadline timer).
    pub async fn read_ready(&self) -> Result<(), AdapterError> {
        let poll = self.inner_ref()?.to_poll_fd().map_err(AdapterError::from)?;
        poll.read_ready().await.map_err(AdapterError::from)
    }

    /// Create a persistent readiness poller for multi-connection shard loops.
    pub(crate) fn readiness(&self) -> Result<StreamReadiness, AdapterError> {
        let inner = self.inner_ref()?;
        let poll = inner.to_poll_fd().map_err(AdapterError::from)?;
        let shutdown_poll = inner.to_poll_fd().map_err(AdapterError::from)?;
        let linger_poll = inner.to_poll_fd().map_err(AdapterError::from)?;
        Ok(StreamReadiness {
            inner: Box::new(poll),
            shutdown_both: Box::new(move || {
                shutdown_poll
                    .shutdown(std::net::Shutdown::Both)
                    .map_err(AdapterError::from)
            }),
            zero_linger: Box::new(move || {
                linger_poll
                    .set_linger(Some(Duration::ZERO))
                    .map_err(AdapterError::from)
            }),
        })
    }

    /// Read into a pooled lease; the lease is returned exactly once.
    ///
    /// compio reads up to the lease's full capacity; callers that pass the
    /// lease result into a bounded layer buffer must preserve any excess as
    /// pending input instead of treating it as an error.
    pub async fn read_from_lease(
        &mut self,
        lease: OwnedLease,
    ) -> (Result<usize, AdapterError>, OwnedLease) {
        match self.inner_mut() {
            Ok(inner) => read_into_lease(inner, lease).await,
            Err(error) => (Err(error), lease),
        }
    }

    /// Write `len` bytes from a pooled lease; the lease is returned once.
    pub async fn write_from_lease(
        &mut self,
        lease: OwnedLease,
        len: usize,
    ) -> (Result<usize, AdapterError>, OwnedLease) {
        match self.inner_mut() {
            Ok(inner) => write_from_lease(inner, lease, len).await,
            Err(error) => (Err(error), lease),
        }
    }

    /// Half-close the write side, sending FIN while keeping the read side.
    pub async fn shutdown_write(&mut self) -> Result<(), AdapterError> {
        let inner = self.inner_mut()?;
        shutdown_stream(inner).await
    }

    /// Close the socket and wait for the runtime to release it.
    pub async fn close(mut self) -> Result<(), AdapterError> {
        let inner = self.inner.take().ok_or(AdapterError::Closed)?;
        inner.close().await.map_err(AdapterError::from)
    }

    /// Reset the connection with zero linger.
    pub async fn reset(mut self) -> Result<(), AdapterError> {
        let inner = self.inner.take().ok_or(AdapterError::Closed)?;
        inner.set_zero_linger().map_err(AdapterError::from)?;
        inner.close().await.map_err(AdapterError::from)
    }

    /// Close or reset the socket in place without an async close future.
    ///
    /// The caller must have dropped any other shared handles (for example the
    /// shard readiness poller) first so dropping the last handle closes the fd.
    pub(crate) fn close_in_place(&mut self, reset: bool) -> Result<(), AdapterError> {
        let Some(inner) = self.inner.take() else {
            return Ok(());
        };
        if reset {
            inner.set_zero_linger().map_err(AdapterError::from)?;
        }
        drop(inner);
        Ok(())
    }
}

/// Private readiness poller kept alive for each registered shard connection.
trait ReadinessPoller {
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn poll_write(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
}

impl<T> ReadinessPoller for compio::runtime::fd::PollFd<T>
where
    T: compio::driver::AsFd + 'static,
    for<'a> &'a T: std::io::Write,
{
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Self::poll_read_ready(self, cx)
    }

    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Self::poll_write_ready(self, cx)
    }

    fn poll_write(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Self::poll_write(self, cx, buf)
    }
}

/// Readiness handle stored by a [`super::shard::CompioShard`].
pub(crate) struct StreamReadiness {
    inner: Box<dyn ReadinessPoller>,
    shutdown_both: Box<dyn Fn() -> Result<(), AdapterError>>,
    zero_linger: Box<dyn Fn() -> Result<(), AdapterError>>,
}

impl StreamReadiness {
    pub(crate) fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_read_ready(cx)
    }

    pub(crate) fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_write_ready(cx)
    }

    pub(crate) fn poll_write(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.inner.poll_write(cx, buf)
    }

    pub(crate) fn shutdown_both(&self) -> Result<(), AdapterError> {
        (self.shutdown_both)()
    }

    pub(crate) fn set_zero_linger(&self) -> Result<(), AdapterError> {
        (self.zero_linger)()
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
