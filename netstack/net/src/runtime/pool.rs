//! Per-shard fixed-class buffer pools with explicit ownership transfer.
//!
//! Storage is preallocated inline at construction. Acquire, inspect, release,
//! and in-flight ownership transfer never allocate and never share state across
//! threads.

use core::cell::RefCell;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::contract::{ByteRange, Lease, LeaseError, LeaseId, LeaseSource};

static NEXT_POOL_OWNER: AtomicU64 = AtomicU64::new(1);

/// One fixed buffer size class.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct BufferClass {
    /// Capacity of each buffer in this class.
    pub capacity: usize,
    /// Number of buffers in this class.
    pub slots: usize,
}

impl BufferClass {
    /// Construct a class.
    #[must_use]
    pub const fn new(capacity: usize, slots: usize) -> Self {
        Self { capacity, slots }
    }
}

/// Generation-bearing token for one pool slot occupancy.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PoolToken {
    /// Lease identifier.
    pub id: LeaseId,
    /// Slot index within the pool.
    pub slot: u16,
    /// Slot generation at acquisition.
    pub generation: u32,
    owner: u64,
}

#[derive(Clone, Copy)]
struct PoolSlot<const CAP: usize> {
    data: Option<[u8; CAP]>,
    capacity: usize,
    active: bool,
    in_flight: bool,
    generation: u32,
    id: LeaseId,
}

impl<const CAP: usize> PoolSlot<CAP> {
    const EMPTY: Self = Self {
        data: None,
        capacity: 0,
        active: false,
        in_flight: false,
        generation: 0,
        id: match LeaseId::new(1) {
            Some(id) => id,
            None => panic!("lease id 1 is nonzero"),
        },
    };
}

struct PoolInner<const CAP: usize, const SLOTS: usize> {
    slots: [PoolSlot<CAP>; SLOTS],
    slot_count: usize,
    active: usize,
    lost: u32,
    next_id: u64,
    max_capacity: usize,
}

/// Single-thread per-shard fixed-capacity buffer pool.
pub struct ShardBufferPool<const CAP: usize, const SLOTS: usize> {
    inner: RefCell<PoolInner<CAP, SLOTS>>,
    owner: u64,
}

impl<const CAP: usize, const SLOTS: usize> ShardBufferPool<CAP, SLOTS> {
    /// Preallocate all classes and slots inline.
    pub fn new(classes: &[BufferClass]) -> Result<Self, LeaseError> {
        if classes.is_empty() || SLOTS == 0 || CAP == 0 {
            return Err(LeaseError::InvalidRange);
        }
        let first_id = LeaseId::new(1).ok_or(LeaseError::InvalidRange)?;
        let mut slots = [PoolSlot::EMPTY; SLOTS];
        let mut slot_count = 0_usize;
        let mut max_capacity = 0_usize;
        for class in classes {
            if class.capacity == 0
                || class.slots == 0
                || class.capacity > CAP
                || class.capacity > u32::MAX as usize
            {
                return Err(LeaseError::InvalidRange);
            }
            let total = slot_count
                .checked_add(class.slots)
                .ok_or(LeaseError::InvalidRange)?;
            if total > SLOTS {
                return Err(LeaseError::InvalidRange);
            }
            max_capacity = max_capacity.max(class.capacity);
            for _ in 0..class.slots {
                slots[slot_count] = PoolSlot {
                    data: Some([0_u8; CAP]),
                    capacity: class.capacity,
                    active: false,
                    in_flight: false,
                    generation: 0,
                    id: first_id,
                };
                slot_count += 1;
            }
        }
        let owner = NEXT_POOL_OWNER.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            inner: RefCell::new(PoolInner {
                slots,
                slot_count,
                active: 0,
                lost: 0,
                next_id: 1,
                max_capacity,
            }),
            owner,
        })
    }

    /// Total configured slots, including lost slots.
    #[must_use]
    pub fn slot_count(&self) -> usize {
        self.inner.borrow().slot_count
    }

    /// Slots currently leased or in flight.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.inner.borrow().active
    }

    /// Slots lost because a lease was dropped while in flight.
    #[must_use]
    pub fn lost_count(&self) -> u32 {
        self.inner.borrow().lost
    }

    /// Largest configured buffer class capacity.
    #[must_use]
    pub fn max_capacity(&self) -> usize {
        self.inner.borrow().max_capacity
    }

    /// Whether a token still names the active generation of its slot.
    #[must_use]
    pub fn is_current(&self, token: PoolToken) -> bool {
        if token.owner != self.owner {
            return false;
        }
        let inner = self.inner.borrow();
        let index = usize::from(token.slot);
        index < inner.slot_count
            && inner.slots[index].active
            && inner.slots[index].id == token.id
            && inner.slots[index].generation == token.generation
    }

    /// Count slots that are free and still own their preallocated buffer.
    #[must_use]
    pub fn available_slots(&self) -> usize {
        let inner = self.inner.borrow();
        inner.slots[..inner.slot_count]
            .iter()
            .filter(|slot| !slot.active && slot.data.is_some())
            .count()
    }

    /// Acquire a lease of at least `min_len` bytes from the smallest fitting class.
    pub fn try_acquire(&self, min_len: usize) -> Result<PoolLease<'_, CAP, SLOTS>, LeaseError> {
        self.acquire_impl(min_len)
    }

    fn acquire_impl(&self, min_len: usize) -> Result<PoolLease<'_, CAP, SLOTS>, LeaseError> {
        let mut inner = self.inner.borrow_mut();
        if min_len == 0 || min_len > inner.max_capacity {
            return Err(LeaseError::InvalidRange);
        }
        let mut selected: Option<usize> = None;
        for index in 0..inner.slot_count {
            let slot = &inner.slots[index];
            if slot.active || slot.data.is_none() || slot.capacity < min_len {
                continue;
            }
            let replace = match selected {
                None => true,
                Some(best) => slot.capacity < inner.slots[best].capacity,
            };
            if replace {
                selected = Some(index);
            }
        }
        let slot_index = selected.ok_or(LeaseError::Exhausted)?;
        let id = LeaseId::new(inner.next_id).ok_or(LeaseError::Exhausted)?;
        inner.next_id = inner.next_id.saturating_add(1);
        let slot = &mut inner.slots[slot_index];
        slot.active = true;
        slot.in_flight = false;
        slot.generation = slot.generation.wrapping_add(1).max(1);
        slot.id = id;
        let capacity = slot.capacity;
        let range = ByteRange::new(0, capacity).ok_or(LeaseError::InvalidRange)?;
        let generation = slot.generation;
        inner.active = inner.active.saturating_add(1);
        Ok(PoolLease {
            inner: &self.inner,
            slot: slot_index,
            token: PoolToken {
                id,
                slot: u16::try_from(slot_index).map_err(|_| LeaseError::InvalidRange)?,
                generation,
                owner: self.owner,
            },
            capacity,
            range,
            released: false,
        })
    }
}

/// A leased buffer from a [`ShardBufferPool`].
pub struct PoolLease<'a, const CAP: usize, const SLOTS: usize> {
    inner: &'a RefCell<PoolInner<CAP, SLOTS>>,
    slot: usize,
    token: PoolToken,
    capacity: usize,
    range: ByteRange,
    released: bool,
}

impl<const CAP: usize, const SLOTS: usize> PoolLease<'_, CAP, SLOTS> {
    /// Occupancy token.
    #[must_use]
    pub const fn token(&self) -> PoolToken {
        self.token
    }

    /// Whether the buffer is currently moved into an I/O operation.
    #[must_use]
    pub fn is_in_flight(&self) -> bool {
        let inner = self.inner.borrow();
        inner
            .slots
            .get(self.slot)
            .is_some_and(|slot| slot.in_flight)
    }

    /// Move the owned buffer into an in-flight operation.
    pub fn take_for_io(&mut self) -> Result<[u8; CAP], LeaseError> {
        let mut inner = self.inner.borrow_mut();
        let slot = inner
            .slots
            .get_mut(self.slot)
            .ok_or(LeaseError::InvalidLease)?;
        if !slot.active || slot.id != self.token.id || slot.generation != self.token.generation {
            return Err(LeaseError::StaleGeneration);
        }
        if slot.in_flight {
            return Err(LeaseError::InUse);
        }
        let data = slot.data.take().ok_or(LeaseError::InvalidLease)?;
        slot.in_flight = true;
        Ok(data)
    }

    /// Return an owned buffer exactly once after an in-flight operation.
    pub fn return_from_io(&mut self, data: [u8; CAP]) -> Result<(), LeaseError> {
        let mut inner = self.inner.borrow_mut();
        let slot = inner
            .slots
            .get_mut(self.slot)
            .ok_or(LeaseError::InvalidLease)?;
        if !slot.active || slot.id != self.token.id || slot.generation != self.token.generation {
            return Err(LeaseError::StaleGeneration);
        }
        if !slot.in_flight {
            return Err(LeaseError::InUse);
        }
        slot.data = Some(data);
        slot.in_flight = false;
        Ok(())
    }
}

impl<const CAP: usize, const SLOTS: usize> Lease for PoolLease<'_, CAP, SLOTS> {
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
        match inner
            .slots
            .get(self.slot)
            .and_then(|slot| slot.data.as_ref())
        {
            Some(data) => f(&data[..self.capacity]),
            None => f(&[]),
        }
    }

    fn with_mut<R>(&mut self, f: impl FnOnce(&mut [u8]) -> R) -> R {
        let mut inner = self.inner.borrow_mut();
        match inner
            .slots
            .get_mut(self.slot)
            .and_then(|slot| slot.data.as_mut())
        {
            Some(data) => f(&mut data[..self.capacity]),
            None => f(&mut []),
        }
    }
}

impl<const CAP: usize, const SLOTS: usize> Drop for PoolLease<'_, CAP, SLOTS> {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        let mut inner = self.inner.borrow_mut();
        let mut released_slot = false;
        let mut lost_slot = false;
        if let Some(slot) = inner.slots.get_mut(self.slot)
            && slot.active
            && slot.id == self.token.id
            && slot.generation == self.token.generation
        {
            released_slot = true;
            if slot.in_flight {
                lost_slot = true;
                slot.in_flight = false;
                slot.data = None;
            }
            slot.active = false;
            slot.generation = slot.generation.wrapping_add(1).max(1);
        }
        if released_slot {
            if lost_slot {
                inner.lost = inner.lost.saturating_add(1);
            }
            inner.active = inner.active.saturating_sub(1);
        }
        self.released = true;
    }
}

impl<const CAP: usize, const SLOTS: usize> LeaseSource for ShardBufferPool<CAP, SLOTS> {
    type Lease<'a>
        = PoolLease<'a, CAP, SLOTS>
    where
        Self: 'a;

    fn try_acquire(&self, min_len: usize) -> Result<Self::Lease<'_>, LeaseError> {
        self.acquire_impl(min_len)
    }
}

#[cfg(test)]
mod tests {
    use super::{BufferClass, ShardBufferPool};
    use crate::contract::{Lease, LeaseError};

    #[test]
    fn pool_selects_smallest_fitting_class_and_tracks_capacity() {
        let pool =
            ShardBufferPool::<16, 3>::new(&[BufferClass::new(8, 1), BufferClass::new(16, 2)])
                .expect("pool");
        assert_eq!(pool.slot_count(), 3);
        let small = pool.try_acquire(4).expect("small");
        assert_eq!(small.capacity(), 8);
        let large = pool.try_acquire(9).expect("large");
        assert_eq!(large.capacity(), 16);
        let large2 = pool.try_acquire(9).expect("large2");
        assert_eq!(pool.active_count(), 3);
        assert_eq!(pool.try_acquire(4).err(), Some(LeaseError::Exhausted));
        assert_eq!(pool.try_acquire(0).err(), Some(LeaseError::InvalidRange));
        assert_eq!(pool.try_acquire(17).err(), Some(LeaseError::InvalidRange));
        drop((small, large, large2));
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.available_slots(), 3);
    }

    #[test]
    fn in_flight_ownership_returns_exactly_once_and_marks_cancellation_lost() {
        let pool = ShardBufferPool::<8, 2>::new(&[BufferClass::new(8, 2)]).expect("pool");
        let mut lease = pool.try_acquire(4).expect("lease");
        let token = lease.token();
        let mut data = lease.take_for_io().expect("take");
        assert!(lease.is_in_flight());
        assert_eq!(lease.take_for_io().err(), Some(LeaseError::InUse));
        assert_eq!(pool.try_acquire(4).map(|other| other.capacity()), Ok(8));
        data[..3].copy_from_slice(b"abc");
        lease.return_from_io(data).expect("return");
        assert!(!lease.is_in_flight());
        assert!(lease.with_slice(|bytes| bytes[..3] == *b"abc"));
        assert!(pool.is_current(token));
        drop(lease);
        assert!(!pool.is_current(token));

        let mut cancelled = pool.try_acquire(4).expect("lease");
        let cancelled_token = cancelled.token();
        let _data = cancelled.take_for_io().expect("take");
        drop(cancelled);
        assert!(!pool.is_current(cancelled_token));
        assert_eq!(pool.lost_count(), 1);
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.available_slots(), 1);
        assert!(pool.try_acquire(4).is_ok());
    }
}
