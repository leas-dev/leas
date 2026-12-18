//! Fixed-capacity deadline timer wheel owned by a shard.

use crate::contract::{ConnId, Deadline, FlowId, Timestamp};

/// Key identifying a timer slot for a connection and optional flow.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct TimerKey {
    /// Connection identifier.
    pub conn: ConnId,
    /// Optional flow identifier.
    pub flow: Option<FlowId>,
    /// Caller-selected timer slot within the connection/flow.
    pub slot: u16,
}

impl TimerKey {
    /// Construct a timer key.
    #[must_use]
    pub const fn new(conn: ConnId, flow: Option<FlowId>, slot: u16) -> Self {
        Self { conn, flow, slot }
    }
}

/// Token returned by arming a timer; the sequence provides stable tie-breaking.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TimerToken {
    /// Timer key.
    pub key: TimerKey,
    /// Scheduling sequence.
    pub seq: u64,
}

/// Typed timer error.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum TimerError {
    /// No free entry exists in the bounded wheel.
    Full,
    /// No active entry matches the key.
    NotFound,
    /// The scheduling sequence overflowed.
    Overflow,
}

#[derive(Clone, Copy, Debug)]
struct TimerSlot {
    key: Option<TimerKey>,
    deadline: Deadline,
    seq: u64,
}

impl TimerSlot {
    const EMPTY: Self = Self {
        key: None,
        deadline: Deadline::new(Timestamp::ZERO),
        seq: 0,
    };
}

/// Preallocated bounded timer wheel.
#[derive(Clone, Debug)]
pub struct TimerWheel<const CAPACITY: usize> {
    slots: [TimerSlot; CAPACITY],
    next_seq: u64,
    active: usize,
}

impl<const CAPACITY: usize> TimerWheel<CAPACITY> {
    /// Construct a wheel with `CAPACITY` inline timer entries.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [TimerSlot::EMPTY; CAPACITY],
            next_seq: 1,
            active: 0,
        }
    }

    /// Configured capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        CAPACITY
    }

    /// Number of armed timers.
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active
    }

    fn take_seq(&mut self) -> Result<u64, TimerError> {
        let seq = self.next_seq;
        self.next_seq = seq.checked_add(1).ok_or(TimerError::Overflow)?;
        Ok(seq)
    }

    /// Arm a new timer or update an existing key, returning its token.
    pub fn arm(&mut self, key: TimerKey, deadline: Deadline) -> Result<TimerToken, TimerError> {
        let seq = self.take_seq()?;
        if let Some(slot) = self.slots.iter_mut().find(|slot| slot.key == Some(key)) {
            slot.deadline = deadline;
            slot.seq = seq;
            return Ok(TimerToken { key, seq });
        }
        let Some(slot) = self.slots.iter_mut().find(|slot| slot.key.is_none()) else {
            return Err(TimerError::Full);
        };
        slot.key = Some(key);
        slot.deadline = deadline;
        slot.seq = seq;
        self.active = self.active.saturating_add(1);
        Ok(TimerToken { key, seq })
    }

    /// Update an existing timer; fails when `key` is not armed.
    pub fn reschedule(
        &mut self,
        key: TimerKey,
        deadline: Deadline,
    ) -> Result<TimerToken, TimerError> {
        let seq = self.take_seq()?;
        let Some(slot) = self.slots.iter_mut().find(|slot| slot.key == Some(key)) else {
            return Err(TimerError::NotFound);
        };
        slot.deadline = deadline;
        slot.seq = seq;
        Ok(TimerToken { key, seq })
    }

    /// Cancel one timer.
    pub fn cancel(&mut self, key: TimerKey) -> Result<(), TimerError> {
        let Some(slot) = self.slots.iter_mut().find(|slot| slot.key == Some(key)) else {
            return Err(TimerError::NotFound);
        };
        slot.key = None;
        slot.deadline = Deadline::new(Timestamp::ZERO);
        slot.seq = 0;
        self.active = self.active.saturating_sub(1);
        Ok(())
    }

    /// Whether a key is currently armed.
    #[must_use]
    pub fn is_armed(&self, key: TimerKey) -> bool {
        self.slots.iter().any(|slot| slot.key == Some(key))
    }

    /// Earliest armed deadline.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Deadline> {
        self.slots
            .iter()
            .filter_map(|slot| slot.key.map(|_| slot.deadline))
            .min()
    }

    /// Pop the earliest due timer in `(deadline, sequence)` order.
    pub fn pop_due(&mut self, now: Timestamp) -> Option<TimerKey> {
        let selected = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.key.is_some() && slot.deadline.is_due(now))
            .min_by_key(|(_, slot)| (slot.deadline.at(), slot.seq))
            .map(|(index, _)| index)?;
        let slot = &mut self.slots[selected];
        let key = slot.key.take()?;
        slot.deadline = Deadline::new(Timestamp::ZERO);
        slot.seq = 0;
        self.active = self.active.saturating_sub(1);
        Some(key)
    }

    /// Remove all timers belonging to one connection, returning the count.
    pub fn remove_connection(&mut self, conn: ConnId) -> usize {
        let mut removed = 0;
        for slot in &mut self.slots {
            if slot.key.is_some_and(|key| key.conn == conn) {
                slot.key = None;
                slot.deadline = Deadline::new(Timestamp::ZERO);
                slot.seq = 0;
                removed += 1;
            }
        }
        self.active = self.active.saturating_sub(removed);
        removed
    }
}

impl<const CAPACITY: usize> Default for TimerWheel<CAPACITY> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{TimerError, TimerKey, TimerWheel};
    use crate::contract::{ConnId, Deadline, FlowId, Timestamp};

    fn key(conn: u64, slot: u16) -> TimerKey {
        TimerKey::new(ConnId::new(conn).expect("conn"), FlowId::new(1), slot)
    }

    #[test]
    fn wheel_orders_ties_by_sequence_and_handles_cancel_reschedule() {
        let mut wheel = TimerWheel::<3>::new();
        let k1 = key(1, 0);
        let k2 = key(1, 1);
        let k3 = key(2, 0);
        let due = Deadline::new(Timestamp::new(10));
        wheel.arm(k1, due).expect("arm");
        let second = wheel.arm(k2, due).expect("arm");
        wheel
            .arm(k3, Deadline::new(Timestamp::new(20)))
            .expect("arm");
        assert_eq!(wheel.arm(key(3, 0), due), Err(TimerError::Full));
        assert!(wheel.is_armed(k1));
        assert_eq!(wheel.active_count(), 3);
        assert_eq!(wheel.pop_due(Timestamp::new(10)), Some(k1));
        assert_eq!(
            wheel
                .reschedule(k2, Deadline::new(Timestamp::new(5)))
                .map(|t| t.seq >= second.seq),
            Ok(true)
        );
        assert_eq!(wheel.pop_due(Timestamp::new(10)), Some(k2));
        assert_eq!(wheel.pop_due(Timestamp::new(10)), None);
        assert_eq!(wheel.cancel(k3), Ok(()));
        assert_eq!(wheel.cancel(k3), Err(TimerError::NotFound));
        assert_eq!(wheel.active_count(), 0);
    }

    #[test]
    fn sequence_overflow_is_typed() {
        let mut wheel = TimerWheel::<1>::new();
        wheel.next_seq = u64::MAX;
        assert_eq!(
            wheel.arm(key(1, 0), Deadline::new(Timestamp::new(1))),
            Err(TimerError::Overflow)
        );
        assert_eq!(wheel.active_count(), 0);
    }

    #[test]
    fn remove_connection_clears_all_entries_without_leak() {
        let mut wheel = TimerWheel::<4>::new();
        let flow = FlowId::new(2);
        let a0 = TimerKey::new(ConnId::new(1).expect("conn"), flow, 0);
        let a1 = TimerKey::new(ConnId::new(1).expect("conn"), None, 1);
        let b0 = TimerKey::new(ConnId::new(2).expect("conn"), None, 0);
        for key in [a0, a1, b0] {
            wheel
                .arm(key, Deadline::new(Timestamp::new(5)))
                .expect("arm");
        }
        assert_eq!(wheel.remove_connection(ConnId::new(1).expect("conn")), 2);
        assert!(!wheel.is_armed(a0));
        assert!(!wheel.is_armed(a1));
        assert!(wheel.is_armed(b0));
        assert_eq!(wheel.active_count(), 1);
        assert_eq!(wheel.pop_due(Timestamp::new(5)), Some(b0));
        assert_eq!(wheel.active_count(), 0);
    }
}
