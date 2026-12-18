//! Per-shard scheduler that multiplexes driver events and timer expirations.

use crate::contract::{ConnId, Deadline, Timestamp};

use super::timer::{TimerError, TimerKey, TimerToken, TimerWheel};

/// Typed shard error.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ShardError {
    /// Driver time moved backwards.
    BackwardsTime,
    /// Timer wheel operation failed.
    Timer(TimerError),
}

impl From<TimerError> for ShardError {
    fn from(error: TimerError) -> Self {
        Self::Timer(error)
    }
}

/// Event produced by a shard turn.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShardEvent<E> {
    /// A deadline fired for a connection/flow timer key.
    Timeout(TimerKey),
    /// The driver observed an I/O completion or readiness event.
    Io(E),
}

/// I/O driver multiplexed by a [`Shard`].
pub trait ShardDriver {
    /// Driver readiness/completion event type.
    type Event;

    /// Inject the current monotonic timestamp.
    fn now(&self) -> Timestamp;

    /// Poll one ready event without blocking.
    fn poll_event(&mut self, now: Timestamp) -> Option<Self::Event>;

    /// Park until the next deadline or an external wakeup.
    fn park_until(&mut self, deadline: Option<Deadline>);
}

/// Per-shard scheduler state; owns only bounded timers and counters.
#[derive(Clone, Debug)]
pub struct Shard<const TIMER_CAPACITY: usize> {
    timers: TimerWheel<TIMER_CAPACITY>,
    now: Timestamp,
    turns: u64,
    fired: u64,
    io_events: u64,
    parks: u64,
}

impl<const TIMER_CAPACITY: usize> Shard<TIMER_CAPACITY> {
    /// Create a shard with a compile-time bounded timer wheel capacity.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            timers: TimerWheel::new(),
            now: Timestamp::ZERO,
            turns: 0,
            fired: 0,
            io_events: 0,
            parks: 0,
        }
    }

    /// Last timestamp observed by the shard.
    #[must_use]
    pub const fn now(&self) -> Timestamp {
        self.now
    }

    /// Number of scheduler turns executed.
    #[must_use]
    pub const fn turns(&self) -> u64 {
        self.turns
    }

    /// Timer expirations delivered.
    #[must_use]
    pub const fn fired(&self) -> u64 {
        self.fired
    }

    /// Driver events delivered.
    #[must_use]
    pub const fn io_events(&self) -> u64 {
        self.io_events
    }

    /// Park operations requested from drivers.
    #[must_use]
    pub const fn parks(&self) -> u64 {
        self.parks
    }

    /// Arm a timer through the shard wheel.
    pub fn arm_timer(
        &mut self,
        key: TimerKey,
        deadline: Deadline,
    ) -> Result<TimerToken, ShardError> {
        Ok(self.timers.arm(key, deadline)?)
    }

    /// Reschedule an armed timer.
    pub fn reschedule_timer(
        &mut self,
        key: TimerKey,
        deadline: Deadline,
    ) -> Result<TimerToken, ShardError> {
        Ok(self.timers.reschedule(key, deadline)?)
    }

    /// Cancel one timer.
    pub fn cancel_timer(&mut self, key: TimerKey) -> Result<(), ShardError> {
        Ok(self.timers.cancel(key)?)
    }

    /// Remove all timers belonging to a reset/dropped connection.
    pub fn reset_connection(&mut self, conn: ConnId) -> usize {
        self.timers.remove_connection(conn)
    }

    /// Next deadline the shard needs to wake for.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Deadline> {
        self.timers.next_deadline()
    }

    /// Fire the earliest due timer at `now`, preserving explicit time.
    pub fn fire_due(&mut self, now: Timestamp) -> Result<Option<TimerKey>, ShardError> {
        if now < self.now {
            return Err(ShardError::BackwardsTime);
        }
        self.now = now;
        let key = self.timers.pop_due(now);
        if key.is_some() {
            self.fired = self.fired.saturating_add(1);
        }
        self.turns = self.turns.saturating_add(1);
        Ok(key)
    }

    /// Execute one scheduler turn: due timer first, then driver readiness,
    /// otherwise park until the next deadline.
    pub fn run_once<D: ShardDriver>(
        &mut self,
        driver: &mut D,
    ) -> Result<Option<ShardEvent<D::Event>>, ShardError> {
        let now = driver.now();
        if now < self.now {
            return Err(ShardError::BackwardsTime);
        }
        self.now = now;
        self.turns = self.turns.saturating_add(1);
        if let Some(key) = self.timers.pop_due(now) {
            self.fired = self.fired.saturating_add(1);
            return Ok(Some(ShardEvent::Timeout(key)));
        }
        if let Some(event) = driver.poll_event(now) {
            self.io_events = self.io_events.saturating_add(1);
            return Ok(Some(ShardEvent::Io(event)));
        }
        self.parks = self.parks.saturating_add(1);
        driver.park_until(self.timers.next_deadline());
        Ok(None)
    }

    /// Run bounded shard turns, invoking `handle` for each produced event.
    ///
    /// The callback receives the explicit `now` and must return whether to
    /// continue; layer steps and action execution belong in that callback.
    pub fn run_until<D, F>(
        &mut self,
        driver: &mut D,
        max_turns: u32,
        mut handle: F,
    ) -> Result<u32, ShardError>
    where
        D: ShardDriver,
        F: FnMut(Timestamp, ShardEvent<D::Event>) -> bool,
    {
        let mut executed = 0;
        while executed < max_turns {
            let event = self.run_once(driver)?;
            executed = executed.saturating_add(1);
            if let Some(event) = event
                && !handle(driver.now(), event)
            {
                break;
            }
        }
        Ok(executed)
    }
}

impl<const TIMER_CAPACITY: usize> Default for Shard<TIMER_CAPACITY> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::super::timer::TimerKey;
    use super::{Shard, ShardDriver, ShardError, ShardEvent};
    use crate::contract::{ConnId, Deadline, Timestamp};

    struct FakeDriver {
        now: Timestamp,
        events: [u32; 4],
        event_len: usize,
        parked: [Option<Deadline>; 4],
        parked_len: usize,
    }

    impl ShardDriver for FakeDriver {
        type Event = u32;

        fn now(&self) -> Timestamp {
            self.now
        }

        fn poll_event(&mut self, _now: Timestamp) -> Option<Self::Event> {
            if self.event_len == 0 {
                None
            } else {
                self.event_len -= 1;
                Some(self.events[self.event_len])
            }
        }

        fn park_until(&mut self, deadline: Option<Deadline>) {
            if self.parked_len < self.parked.len() {
                self.parked[self.parked_len] = deadline;
                self.parked_len += 1;
            }
        }
    }

    #[test]
    fn shard_prioritizes_timers_and_parks_until_deadline() {
        let mut shard = Shard::<2>::new();
        let key = TimerKey::new(ConnId::new(1).expect("conn"), None, 0);
        let deadline = Deadline::new(Timestamp::new(10));
        shard.arm_timer(key, deadline).expect("arm");
        let mut driver = FakeDriver {
            now: Timestamp::new(1),
            events: [0; 4],
            event_len: 0,
            parked: [None; 4],
            parked_len: 0,
        };
        assert_eq!(shard.run_once(&mut driver), Ok(None));
        assert_eq!(&driver.parked[..driver.parked_len], &[Some(deadline)]);
        assert_eq!(shard.parks(), 1);

        driver.now = Timestamp::new(5);
        driver.events[0] = 7;
        driver.event_len = 1;
        assert_eq!(shard.run_once(&mut driver), Ok(Some(ShardEvent::Io(7))));
        assert_eq!(shard.io_events(), 1);

        driver.now = Timestamp::new(10);
        driver.events[0] = 8;
        driver.event_len = 1;
        assert_eq!(
            shard.run_once(&mut driver),
            Ok(Some(ShardEvent::Timeout(key)))
        );
        assert_eq!(shard.fired(), 1);

        driver.now = Timestamp::new(9);
        assert_eq!(shard.run_once(&mut driver), Err(ShardError::BackwardsTime));
    }

    #[test]
    fn run_until_delivers_events_and_stops_when_callback_returns_false() {
        let mut shard = Shard::<2>::new();
        let key = TimerKey::new(ConnId::new(1).expect("conn"), None, 0);
        let deadline = Deadline::new(Timestamp::new(5));
        shard.arm_timer(key, deadline).expect("arm");
        let mut driver = FakeDriver {
            now: Timestamp::new(5),
            events: [0; 4],
            event_len: 0,
            parked: [None; 4],
            parked_len: 0,
        };
        let mut seen = 0_u32;
        let turns = shard
            .run_until(&mut driver, 4, |now, event| {
                assert_eq!(now, Timestamp::new(5));
                if matches!(event, ShardEvent::Timeout(_)) {
                    seen += 1;
                    return false;
                }
                true
            })
            .expect("run");
        assert_eq!(turns, 1);
        assert_eq!(seen, 1);
    }
}
