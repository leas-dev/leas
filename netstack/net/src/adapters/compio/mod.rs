//! compio runtime and OS-socket edge adapter.
//!
//! compio types stay private to this module tree; callers see only own
//! contract types, standard library types, and these adapter wrappers.

#![allow(clippy::future_not_send)]

pub mod buffer;
pub mod net;
pub mod runtime;
pub mod shard;

pub use buffer::{BufferClass, OwnedBufferPool, OwnedLease, OwnedLeaseToken, PoolLeaseError};
pub use net::{DatagramConn, StreamConn, StreamListener};
pub use runtime::{RuntimeError, ShardRuntime, TaskError, TaskHandle, sleep_ns};
pub use shard::{CompioShard, ShardRunError, ShardStreamReport};

use std::fmt;

use crate::contract::LeaseError;

/// Typed error at the compio adapter boundary.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum AdapterError {
    /// An OS operation failed with a stable error kind.
    Io(std::io::ErrorKind),
    /// A buffer lease operation failed.
    Lease(LeaseError),
    /// The connection was closed or shut down.
    Closed,
    /// The requested length exceeds the leased buffer.
    BufferTooSmall,
    /// The address or argument was invalid.
    InvalidArgument,
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "io error: {kind:?}"),
            Self::Lease(error) => write!(f, "lease error: {error:?}"),
            Self::Closed => f.write_str("connection closed"),
            Self::BufferTooSmall => f.write_str("buffer too small"),
            Self::InvalidArgument => f.write_str("invalid argument"),
        }
    }
}

impl std::error::Error for AdapterError {}

impl From<std::io::Error> for AdapterError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl From<LeaseError> for AdapterError {
    fn from(error: LeaseError) -> Self {
        Self::Lease(error)
    }
}
