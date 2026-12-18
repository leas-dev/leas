//! Non-blocking buffer lease contracts owned by adapters or Lab.
//!
//! A lease is a move-only capability: the only way to return it is to call
//! [`Lease::release`] (or drop it, which invokes the concrete lease's `Drop`).
//! Core code never waits for a lease and never allocates one.

use core::fmt;

use super::buf::ByteRange;

/// Opaque lease identifier unique within a source.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct LeaseId(u64);

impl LeaseId {
    /// Create a nonzero lease identifier.
    #[must_use]
    pub const fn new(raw: u64) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// Return the raw identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Return the next identifier, or `None` at the numeric limit.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Self::new(next),
            None => None,
        }
    }
}

/// Error returned by lease acquisition or validation.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeaseError {
    /// No slot of sufficient capacity is available.
    Exhausted,
    /// The requested minimum length exceeds all slot capacities.
    InvalidRange,
    /// The lease's generation does not match its source slot.
    StaleGeneration,
    /// A lease or slot is still active and cannot be reused.
    InUse,
    /// The lease belongs to a different source.
    InvalidLease,
}

impl fmt::Debug for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Exhausted => "Exhausted",
            Self::InvalidRange => "InvalidRange",
            Self::StaleGeneration => "StaleGeneration",
            Self::InUse => "InUse",
            Self::InvalidLease => "InvalidLease",
        })
    }
}

/// Move-only borrowed buffer lease.
pub trait Lease: Sized {
    /// Lease identifier.
    fn id(&self) -> LeaseId;

    /// Valid byte range currently covered by the lease.
    fn range(&self) -> ByteRange;

    /// Total capacity of the leased slot.
    fn capacity(&self) -> usize;

    /// Borrow the lease contents.
    fn with_slice<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R;

    /// Mutably borrow the lease contents.
    fn with_mut<R>(&mut self, f: impl FnOnce(&mut [u8]) -> R) -> R;

    /// Consume the lease, returning its slot exactly once.
    fn release(self) {
        drop(self);
    }

    /// Current valid length.
    fn len(&self) -> usize {
        self.range().len()
    }

    /// Whether the lease is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Source of non-blocking buffer leases.
///
/// Acquisition must not block, allocate, or wait on an async channel.
pub trait LeaseSource {
    /// Concrete lease type returned by this source.
    type Lease<'a>: Lease
    where
        Self: 'a;

    /// Try to acquire a lease with at least `min_len` bytes of capacity.
    fn try_acquire(&self, min_len: usize) -> Result<Self::Lease<'_>, LeaseError>;
}
