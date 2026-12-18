//! Internal owned-buffer bridge between compio operations and core leases.
//!
//! A lease is moved into an operation, its fixed array is transferred to
//! compio, and the same lease is returned with the buffer on completion. If
//! the operation future is dropped while pending, the compiled future drops
//! the lease while its slot is in flight; the pool marks that slot lost and
//! never reissues it. No silent double-return is possible.

use compio::buf::{IntoInner, IoBuf};
use compio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use super::AdapterError;
use crate::contract::{Lease, LeaseError};

pub use crate::runtime::pool::{
    BufferClass, PoolLease as OwnedLease, PoolToken as OwnedLeaseToken,
    ShardBufferPool as OwnedBufferPool,
};

/// Error alias for lease bridge operations.
pub type PoolLeaseError = LeaseError;

/// Read into a leased fixed buffer, returning the lease exactly once.
pub(crate) async fn read_into_lease<
    'a,
    S: AsyncRead + Unpin,
    const CAP: usize,
    const SLOTS: usize,
>(
    stream: &mut S,
    mut lease: OwnedLease<'a, CAP, SLOTS>,
) -> (Result<usize, AdapterError>, OwnedLease<'a, CAP, SLOTS>) {
    let capacity = lease.capacity();
    let buffer = match lease.take_for_io() {
        Ok(buffer) => buffer,
        Err(error) => return (Err(AdapterError::Lease(error)), lease),
    };
    let slice = IoBuf::slice(buffer, ..capacity);
    let (result, slice) = stream.read(slice).await.into_parts();
    let buffer = slice.into_inner();
    let restore = lease.return_from_io(buffer);
    let outcome = match (result, restore) {
        (Ok(read), Ok(())) => Ok(read),
        (Ok(_), Err(error)) => Err(AdapterError::Lease(error)),
        (Err(error), _) => Err(AdapterError::Io(error.kind())),
    };
    (outcome, lease)
}

/// Write `len` bytes from a leased fixed buffer, returning the lease once.
pub(crate) async fn write_from_lease<
    'a,
    S: AsyncWrite + Unpin,
    const CAP: usize,
    const SLOTS: usize,
>(
    stream: &mut S,
    mut lease: OwnedLease<'a, CAP, SLOTS>,
    len: usize,
) -> (Result<usize, AdapterError>, OwnedLease<'a, CAP, SLOTS>) {
    if len > lease.capacity() {
        return (Err(AdapterError::BufferTooSmall), lease);
    }
    let buffer = match lease.take_for_io() {
        Ok(buffer) => buffer,
        Err(error) => return (Err(AdapterError::Lease(error)), lease),
    };
    let slice = IoBuf::slice(buffer, ..len);
    let (result, slice) = stream.write_all(slice).await.into_parts();
    let buffer = slice.into_inner();
    let restore = lease.return_from_io(buffer);
    let outcome = match (result, restore) {
        (Ok(()), Ok(())) => Ok(len),
        (Ok(()), Err(error)) => Err(AdapterError::Lease(error)),
        (Err(error), _) => Err(AdapterError::Io(error.kind())),
    };
    (outcome, lease)
}

/// Send a leased fixed buffer as one datagram.
pub(crate) async fn send_to_lease<'a, S: SendToLease, const CAP: usize, const SLOTS: usize>(
    socket: &S,
    mut lease: OwnedLease<'a, CAP, SLOTS>,
    len: usize,
    peer: std::net::SocketAddr,
) -> (Result<usize, AdapterError>, OwnedLease<'a, CAP, SLOTS>) {
    if len > lease.capacity() {
        return (Err(AdapterError::BufferTooSmall), lease);
    }
    let buffer = match lease.take_for_io() {
        Ok(buffer) => buffer,
        Err(error) => return (Err(AdapterError::Lease(error)), lease),
    };
    let (result, buffer) = socket.send_buffer(buffer, len, peer).await.into_parts();
    let restore = lease.return_from_io(buffer);
    let outcome = match (result, restore) {
        (Ok(sent), Ok(())) => Ok(sent),
        (Ok(_), Err(error)) => Err(AdapterError::Lease(error)),
        (Err(error), _) => Err(AdapterError::Io(error.kind())),
    };
    (outcome, lease)
}

/// Receive one datagram into a leased fixed buffer.
pub(crate) async fn recv_from_lease<'a, S: RecvFromLease, const CAP: usize, const SLOTS: usize>(
    socket: &S,
    mut lease: OwnedLease<'a, CAP, SLOTS>,
) -> (
    Result<(usize, std::net::SocketAddr), AdapterError>,
    OwnedLease<'a, CAP, SLOTS>,
) {
    let capacity = lease.capacity();
    let buffer = match lease.take_for_io() {
        Ok(buffer) => buffer,
        Err(error) => return (Err(AdapterError::Lease(error)), lease),
    };
    let (result, buffer) = socket.recv_buffer(buffer, capacity).await.into_parts();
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
    async fn send_buffer<const CAP: usize>(
        &self,
        buffer: [u8; CAP],
        len: usize,
        peer: std::net::SocketAddr,
    ) -> compio::buf::BufResult<usize, [u8; CAP]>;
}

/// Private trait keeping compio's `UdpSocket` type out of public signatures.
pub(crate) trait RecvFromLease {
    async fn recv_buffer<const CAP: usize>(
        &self,
        buffer: [u8; CAP],
        capacity: usize,
    ) -> compio::buf::BufResult<(usize, std::net::SocketAddr), [u8; CAP]>;
}

pub(crate) async fn shutdown_stream<S: AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), AdapterError> {
    stream
        .shutdown()
        .await
        .map_err(|error| AdapterError::Io(error.kind()))
}
