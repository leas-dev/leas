//! Internal owned-buffer bridge between compio operations and core leases.
//!
//! A lease is moved into an operation, its `Vec<u8>` ownership is transferred
//! to compio, and the same lease is returned with the buffer on completion. If
//! the operation future is dropped while pending, the compiled future drops the
//! lease while its slot is in flight; the pool marks that slot lost and never
//! reissues it. No silent double-return is possible.

use compio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use super::AdapterError;
use crate::contract::{Lease, LeaseError};

pub use crate::runtime::pool::{
    BufferClass, PoolLease as OwnedLease, PoolToken as OwnedLeaseToken,
    ShardBufferPool as OwnedBufferPool,
};

/// Error alias for lease bridge operations.
pub type PoolLeaseError = LeaseError;

/// Read into a leased buffer, returning the lease exactly once.
pub(crate) async fn read_into_lease<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut lease: OwnedLease,
) -> (Result<usize, AdapterError>, OwnedLease) {
    let buffer = match lease.take_for_io() {
        Ok(buffer) => buffer,
        Err(error) => return (Err(AdapterError::Lease(error)), lease),
    };
    let (result, buffer) = stream.read(buffer).await.into_parts();
    let restore = lease.return_from_io(buffer);
    let outcome = match (result, restore) {
        (Ok(read), Ok(())) => Ok(read),
        (Ok(_), Err(error)) => Err(AdapterError::Lease(error)),
        (Err(error), _) => Err(AdapterError::Io(error.kind())),
    };
    (outcome, lease)
}

/// Write `len` bytes from a leased buffer, returning the lease exactly once.
pub(crate) async fn write_from_lease<S: AsyncWrite + Unpin>(
    stream: &mut S,
    mut lease: OwnedLease,
    len: usize,
) -> (Result<usize, AdapterError>, OwnedLease) {
    if len > lease.capacity() {
        return (Err(AdapterError::BufferTooSmall), lease);
    }
    let mut buffer = match lease.take_for_io() {
        Ok(buffer) => buffer,
        Err(error) => return (Err(AdapterError::Lease(error)), lease),
    };
    buffer.truncate(len);
    let (result, buffer) = stream.write_all(buffer).await.into_parts();
    let restore = lease.return_from_io(buffer);
    let outcome = match (result, restore) {
        (Ok(()), Ok(())) => Ok(len),
        (Ok(()), Err(error)) => Err(AdapterError::Lease(error)),
        (Err(error), _) => Err(AdapterError::Io(error.kind())),
    };
    (outcome, lease)
}

/// Send a leased buffer as one datagram.
pub(crate) async fn send_to_lease<S>(
    socket: &S,
    mut lease: OwnedLease,
    len: usize,
    peer: std::net::SocketAddr,
) -> (Result<usize, AdapterError>, OwnedLease)
where
    S: SendToLease,
{
    if len > lease.capacity() {
        return (Err(AdapterError::BufferTooSmall), lease);
    }
    let mut buffer = match lease.take_for_io() {
        Ok(buffer) => buffer,
        Err(error) => return (Err(AdapterError::Lease(error)), lease),
    };
    buffer.truncate(len);
    let (result, buffer) = socket.send_buffer(buffer, peer).await.into_parts();
    let restore = lease.return_from_io(buffer);
    let outcome = match (result, restore) {
        (Ok(sent), Ok(())) => Ok(sent),
        (Ok(_), Err(error)) => Err(AdapterError::Lease(error)),
        (Err(error), _) => Err(AdapterError::Io(error.kind())),
    };
    (outcome, lease)
}

/// Receive one datagram into a leased buffer.
pub(crate) async fn recv_from_lease<S>(
    socket: &S,
    mut lease: OwnedLease,
) -> (
    Result<(usize, std::net::SocketAddr), AdapterError>,
    OwnedLease,
)
where
    S: RecvFromLease,
{
    let buffer = match lease.take_for_io() {
        Ok(buffer) => buffer,
        Err(error) => return (Err(AdapterError::Lease(error)), lease),
    };
    let (result, buffer) = socket.recv_buffer(buffer).await.into_parts();
    let restore = lease.return_from_io(buffer);
    let outcome = match (result, restore) {
        (Ok(received), Ok(())) => Ok(received),
        (Ok(_), Err(error)) => Err(AdapterError::Lease(error)),
        (Err(error), _) => Err(AdapterError::Io(error.kind())),
    };
    (outcome, lease)
}

/// Private trait keeping compio's `UdpSocket` type out of public signatures.
pub(crate) trait SendToLease {
    async fn send_buffer(
        &self,
        buffer: Vec<u8>,
        peer: std::net::SocketAddr,
    ) -> compio::buf::BufResult<usize, Vec<u8>>;
}

/// Private trait keeping compio's `UdpSocket` type out of public signatures.
pub(crate) trait RecvFromLease {
    async fn recv_buffer(
        &self,
        buffer: Vec<u8>,
    ) -> compio::buf::BufResult<(usize, std::net::SocketAddr), Vec<u8>>;
}

pub(crate) async fn shutdown_stream<S: AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), AdapterError> {
    stream
        .shutdown()
        .await
        .map_err(|error| AdapterError::Io(error.kind()))
}
