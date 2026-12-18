//! Deterministic virtual clock and deadline queue.

use std::fmt;

use leas_net::contract::{Deadline, Timestamp};

/// Error returned by virtual clock operations.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ClockError {
    /// The target timestamp is earlier than the current virtual time.
    Backwards,
    /// A timer or timestamp would overflow.
    Overflow,
}

impl fmt::Display for ClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Backwards => "clock target is earlier than now",
            Self::Overflow => "timer identifier or timestamp overflow",
        })
    }
}

impl std::error::Error for ClockError {}

/// A timer that fired during [`VirtualClock::advance_to`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FiredTimer {
    /// Timer identifier returned by [`VirtualClock::schedule`].
    pub id: u64,
    /// Caller-supplied tag.
    pub tag: u64,
    /// Deadline that fired.
    pub deadline: Deadline,
}

#[derive(Clone, Copy, Debug)]
struct TimerEntry {
    id: u64,
    tag: u64,
    deadline: Deadline,
    order: u64,
}

/// Monotonic virtual clock with a deterministic deadline queue.
#[derive(Clone, Debug)]
pub struct VirtualClock {
    now: Timestamp,
    next_id: u64,
    next_order: u64,
    entries: Vec<TimerEntry>,
}

impl VirtualClock {
    /// Create a clock starting at `start`.
    #[must_use]
    pub const fn new(start: Timestamp) -> Self {
        Self {
            now: start,
            next_id: 1,
            next_order: 1,
            entries: Vec::new(),
        }
    }

    /// Current virtual time.
    #[must_use]
    pub const fn now(&self) -> Timestamp {
        self.now
    }

    /// Schedule a timer to fire at `deadline` and return its identifier.
    pub fn schedule(&mut self, deadline: Deadline, tag: u64) -> Result<u64, ClockError> {
        let id = self.next_id;
        let next_id = id.checked_add(1).ok_or(ClockError::Overflow)?;
        let order = self.next_order;
        let next_order = order.checked_add(1).ok_or(ClockError::Overflow)?;
        self.entries.push(TimerEntry {
            id,
            tag,
            deadline,
            order,
        });
        self.next_id = next_id;
        self.next_order = next_order;
        Ok(id)
    }

    /// Cancel a pending timer; returns whether it was present.
    pub fn cancel(&mut self, id: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.id != id);
        self.entries.len() != before
    }

    /// Earliest pending deadline, if any.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Deadline> {
        self.entries.iter().map(|entry| entry.deadline).min()
    }

    /// Number of pending timers.
    #[must_use]
    pub const fn pending(&self) -> usize {
        self.entries.len()
    }

    /// Advance virtual time to `target` and fire all due timers in
    /// `(deadline, scheduling_order)` order.
    pub fn advance_to(&mut self, target: Timestamp) -> Result<Vec<FiredTimer>, ClockError> {
        if target < self.now {
            return Err(ClockError::Backwards);
        }
        self.now = target;
        let mut due = Vec::new();
        let mut remaining = Vec::with_capacity(self.entries.len());
        for entry in self.entries.drain(..) {
            if entry.deadline.at() <= target {
                due.push(entry);
            } else {
                remaining.push(entry);
            }
        }
        self.entries = remaining;
        due.sort_by_key(|entry| (entry.deadline.at(), entry.order));
        Ok(due
            .into_iter()
            .map(|entry| FiredTimer {
                id: entry.id,
                tag: entry.tag,
                deadline: entry.deadline,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::{ClockError, VirtualClock};
    use leas_net::contract::{Deadline, Timestamp};

    #[test]
    fn deadlines_fire_in_deadline_then_schedule_order() {
        let mut clock = VirtualClock::new(Timestamp::ZERO);
        let later = Deadline::new(Timestamp::new(20));
        let tied = Deadline::new(Timestamp::new(10));
        let first = clock.schedule(tied, 1).expect("timer");
        let second = clock.schedule(tied, 2).expect("timer");
        let third = clock.schedule(later, 3).expect("timer");
        assert_eq!(clock.pending(), 3);
        assert_eq!(clock.next_deadline(), Some(tied));
        assert!(clock.cancel(second));
        assert!(!clock.cancel(999));

        let fired = clock.advance_to(Timestamp::new(20)).expect("advance");
        assert_eq!(
            fired.iter().map(|timer| timer.id).collect::<Vec<_>>(),
            vec![first, third]
        );
        assert_eq!(fired[0].tag, 1);
        assert_eq!(clock.pending(), 0);
        assert_eq!(clock.now(), Timestamp::new(20));
        assert_eq!(
            clock.advance_to(Timestamp::new(19)),
            Err(ClockError::Backwards)
        );
    }

    #[test]
    fn clock_can_advance_hours_without_sleeping() {
        let mut clock = VirtualClock::new(Timestamp::ZERO);
        let deadline =
            Deadline::after(Timestamp::ZERO, 6 * 60 * 60 * 1_000_000_000).expect("six hours");
        clock.schedule(deadline, 7).expect("timer");
        let fired = clock
            .advance_to(Timestamp::new(6 * 60 * 60 * 1_000_000_000))
            .expect("advance");
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].tag, 7);
    }
}
