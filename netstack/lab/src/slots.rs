//! Lab-owned fixed-capacity lease pool used by W0 tests.
//!
//! Storage is allocated once at pool construction; acquire, inspect, and
//! release do not allocate. W1 implements the production per-shard pool
//! behind the same core [`LeaseSource`] contract.

use std::cell::RefCell;
use std::rc::Rc;

use leas_net::contract::{ByteRange, Lease, LeaseError, LeaseId, LeaseSource};

/// Generation-bearing token for one pool slot occupancy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LeaseToken {
    /// Lease identifier.
    pub id: LeaseId,
    /// Pool slot index.
    pub slot: u16,
    /// Slot generation at acquisition.
    pub generation: u32,
}

struct Slot {
    data: Vec<u8>,
    active: bool,
    generation: u32,
    id: LeaseId,
}

struct PoolInner {
    slots: Vec<Slot>,
    active: usize,
    next_id: u64,
}

/// Shared fixed-capacity slab of byte leases.
#[derive(Clone)]
pub struct FixedLeasePool {
    inner: Rc<RefCell<PoolInner>>,
}

impl FixedLeasePool {
    /// Preallocate `slots` buffers of `capacity` bytes each.
    pub fn new(slots: usize, capacity: usize) -> Result<Self, LeaseError> {
        if slots == 0 || capacity == 0 || slots > usize::from(u16::MAX) {
            return Err(LeaseError::InvalidRange);
        }
        let first_id = LeaseId::new(1).ok_or(LeaseError::InvalidRange)?;
        let slots_vec = (0..slots)
            .map(|_| Slot {
                data: vec![0_u8; capacity],
                active: false,
                generation: 0,
                id: first_id,
            })
            .collect::<Vec<_>>();
        let inner = PoolInner {
            slots: slots_vec,
            active: 0,
            next_id: 1,
        };
        Ok(Self {
            inner: Rc::new(RefCell::new(inner)),
        })
    }

    /// Number of slots currently holding a lease.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.inner.borrow().active
    }

    /// Number of slots in the pool.
    #[must_use]
    pub fn slot_count(&self) -> usize {
        self.inner.borrow().slots.len()
    }

    /// Whether a previously issued token still names the active generation.
    #[must_use]
    pub fn is_current(&self, token: LeaseToken) -> bool {
        let inner = self.inner.borrow();
        inner
            .slots
            .get(usize::from(token.slot))
            .is_some_and(|slot| {
                slot.active && slot.id == token.id && slot.generation == token.generation
            })
    }
}

/// Lease borrowed from a [`FixedLeasePool`].
pub struct FixedLease {
    inner: Rc<RefCell<PoolInner>>,
    slot: usize,
    token: LeaseToken,
    capacity: usize,
    range: ByteRange,
    released: bool,
}

impl FixedLease {
    /// Return the generation token for this occupancy.
    #[must_use]
    pub const fn token(&self) -> LeaseToken {
        self.token
    }
}

impl Lease for FixedLease {
    fn id(&self) -> LeaseId {
        self.token.id
    }

    fn range(&self) -> ByteRange {
        self.range
    }

    fn capacity(&self) -> usize {
        self.capacity
    }

    fn with_slice<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        let inner = self.inner.borrow();
        f(&inner.slots[self.slot].data)
    }

    fn with_mut<R>(&mut self, f: impl FnOnce(&mut [u8]) -> R) -> R {
        let mut inner = self.inner.borrow_mut();
        f(&mut inner.slots[self.slot].data)
    }
}

impl Drop for FixedLease {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        let mut inner = self.inner.borrow_mut();
        if let Some(slot) = inner.slots.get_mut(self.slot)
            && slot.active
            && slot.id == self.token.id
            && slot.generation == self.token.generation
        {
            slot.active = false;
            slot.generation = slot.generation.wrapping_add(1).max(1);
            inner.active = inner.active.saturating_sub(1);
        }
        self.released = true;
    }
}

impl LeaseSource for FixedLeasePool {
    type Lease<'a>
        = FixedLease
    where
        Self: 'a;

    fn try_acquire(&self, min_len: usize) -> Result<Self::Lease<'_>, LeaseError> {
        let mut inner = self.inner.borrow_mut();
        let max_capacity = inner
            .slots
            .iter()
            .map(|slot| slot.data.len())
            .max()
            .unwrap_or(0);
        if min_len == 0 || min_len > max_capacity {
            return Err(LeaseError::InvalidRange);
        }
        let slot_index = inner
            .slots
            .iter()
            .position(|slot| !slot.active && slot.data.len() >= min_len)
            .ok_or(LeaseError::Exhausted)?;
        let id = LeaseId::new(inner.next_id).ok_or(LeaseError::Exhausted)?;
        inner.next_id = inner.next_id.saturating_add(1);
        let slot = &mut inner.slots[slot_index];
        slot.active = true;
        slot.generation = slot.generation.wrapping_add(1).max(1);
        slot.id = id;
        let capacity = slot.data.len();
        let range = ByteRange::new(0, capacity).ok_or(LeaseError::InvalidRange)?;
        let generation = slot.generation;
        inner.active = inner.active.saturating_add(1);
        drop(inner);
        Ok(FixedLease {
            inner: Rc::clone(&self.inner),
            slot: slot_index,
            token: LeaseToken {
                id,
                slot: u16::try_from(slot_index).map_err(|_| LeaseError::InvalidRange)?,
                generation,
            },
            capacity,
            range,
            released: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{FixedLeasePool, LeaseToken};
    use leas_net::contract::{Lease, LeaseError, LeaseId, LeaseSource};

    #[test]
    fn pool_enforces_capacity_and_rejects_reissue_while_active() {
        let pool = FixedLeasePool::new(2, 16).expect("pool");
        assert!(FixedLeasePool::new(0, 16).is_err());
        assert!(FixedLeasePool::new(2, 0).is_err());
        let first = pool.try_acquire(8).expect("first");
        let first_token = first.token();
        let second = pool.try_acquire(8).expect("second");
        assert_eq!(pool.active_count(), 2);
        assert_eq!(pool.try_acquire(8).err(), Some(LeaseError::Exhausted));
        assert_ne!(first_token.id, second.token().id);
        assert_eq!(first.capacity(), 16);
        assert_eq!(first.len(), 16);
        assert!(pool.is_current(first_token));
        assert!(pool.is_current(second.token()));

        drop(first);
        assert_eq!(pool.active_count(), 1);
        assert!(!pool.is_current(first_token));
        let reused = pool.try_acquire(8).expect("reused");
        assert!(!pool.is_current(first_token));
        assert!(pool.is_current(reused.token()));
        drop(second);
        drop(reused);
        assert_eq!(pool.active_count(), 0);
    }

    #[test]
    fn pool_refuses_invalid_sizes_and_writes_in_place() {
        let pool = FixedLeasePool::new(1, 8).expect("pool");
        assert_eq!(pool.try_acquire(0).err(), Some(LeaseError::InvalidRange));
        assert_eq!(pool.try_acquire(9).err(), Some(LeaseError::InvalidRange));
        let mut lease = pool.try_acquire(4).expect("lease");
        lease.with_mut(|bytes| bytes[..4].copy_from_slice(b"test"));
        assert!(lease.with_slice(|bytes| bytes[..4] == *b"test"));
        let token = lease.token();
        assert_eq!(token.id, LeaseId::new(token.id.get()).expect("nonzero"));
        drop(lease);

        let mut stale = LeaseToken {
            id: LeaseId::new(999).expect("id"),
            slot: 0,
            generation: 0,
        };
        assert!(!pool.is_current(stale));
        stale.slot = u16::MAX;
        assert!(!pool.is_current(stale));
    }

    #[test]
    fn pool_slot_cycles_advance_generation() {
        let pool = FixedLeasePool::new(1, 4).expect("pool");
        let first = pool.try_acquire(1).expect("first");
        let first_token = first.token();
        drop(first);
        let second = pool.try_acquire(1).expect("second");
        assert_ne!(first_token.generation, second.token().generation);
        assert!(!pool.is_current(first_token));
        assert!(pool.is_current(second.token()));
    }
}
