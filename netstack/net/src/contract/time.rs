//! Injected monotonic time and checked deadlines.

use core::fmt;

/// Monotonic timestamp in nanoseconds from an adapter-supplied origin.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(u64);

impl Timestamp {
    /// Origin timestamp.
    pub const ZERO: Self = Self(0);

    /// Create a timestamp from nanoseconds.
    #[must_use]
    pub const fn new(nanos: u64) -> Self {
        Self(nanos)
    }

    /// Return nanoseconds since the origin.
    #[must_use]
    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    /// Add a non-negative duration with overflow refusal.
    #[must_use]
    pub const fn checked_add(self, delta_ns: u64) -> Option<Self> {
        match self.0.checked_add(delta_ns) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }

    /// Subtract a duration without going below zero.
    #[must_use]
    pub const fn checked_sub(self, delta_ns: u64) -> Option<Self> {
        match self.0.checked_sub(delta_ns) {
            Some(previous) => Some(Self(previous)),
            None => None,
        }
    }

    /// Non-negative elapsed time from an earlier timestamp.
    #[must_use]
    pub const fn saturating_since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Timestamp({}ns)", self.0)
    }
}

/// Absolute monotonic deadline.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Deadline(Timestamp);

impl Deadline {
    /// Create a deadline at an absolute timestamp.
    #[must_use]
    pub const fn new(at: Timestamp) -> Self {
        Self(at)
    }

    /// Create a deadline after `delta_ns`, refusing overflow.
    #[must_use]
    pub const fn after(now: Timestamp, delta_ns: u64) -> Option<Self> {
        match now.checked_add(delta_ns) {
            Some(at) => Some(Self(at)),
            None => None,
        }
    }

    /// Return the deadline timestamp.
    #[must_use]
    pub const fn at(self) -> Timestamp {
        self.0
    }

    /// Return whether the deadline has been reached at `now`.
    #[must_use]
    pub const fn is_due(self, now: Timestamp) -> bool {
        now.0 >= self.0.0
    }

    /// Return remaining nanoseconds; zero when due.
    #[must_use]
    pub const fn remaining_ns(self, now: Timestamp) -> u64 {
        self.0.0.saturating_sub(now.0)
    }
}

impl fmt::Debug for Deadline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Deadline({}ns)", self.0.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{Deadline, Timestamp};

    #[test]
    fn timestamp_and_deadline_edges_are_checked() {
        let zero = Timestamp::ZERO;
        assert_eq!(zero.checked_sub(1), None);
        assert_eq!(Timestamp::new(u64::MAX).checked_add(1), None);
        let at = Timestamp::new(100).checked_add(50).expect("fits");
        assert_eq!(at.as_nanos(), 150);
        assert_eq!(at.saturating_since(zero), 150);

        assert_eq!(Deadline::after(Timestamp::new(u64::MAX), 1), None);
        let deadline = Deadline::after(Timestamp::new(100), 50).expect("fits");
        assert!(!deadline.is_due(Timestamp::new(149)));
        assert!(deadline.is_due(Timestamp::new(150)));
        assert!(deadline.is_due(Timestamp::new(151)));
        assert_eq!(deadline.remaining_ns(Timestamp::new(120)), 30);
        assert_eq!(deadline.remaining_ns(Timestamp::new(151)), 0);
    }
}
