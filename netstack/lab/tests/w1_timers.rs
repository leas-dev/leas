#![cfg(feature = "compio-tests")]
#![allow(clippy::future_not_send)]

use leas_net::adapters::compio::{ShardRuntime, sleep_ns};
use leas_net::contract::{ConnId, Deadline, FlowId, Timestamp};
use leas_net::runtime::{Shard, ShardDriver, ShardError, ShardEvent, TimerError, TimerKey};

struct FakeDriver {
    now: Timestamp,
    events: Vec<u32>,
    parked: Vec<Option<Deadline>>,
}

impl ShardDriver for FakeDriver {
    type Event = u32;

    fn now(&self) -> Timestamp {
        self.now
    }

    fn poll_event(&mut self, _now: Timestamp) -> Option<Self::Event> {
        self.events.pop()
    }

    fn park_until(&mut self, deadline: Option<Deadline>) {
        self.parked.push(deadline);
    }
}

fn key(conn: u64, flow: Option<u64>, slot: u16) -> TimerKey {
    TimerKey::new(
        ConnId::new(conn).expect("conn"),
        flow.map(|id| FlowId::new(id).expect("flow")),
        slot,
    )
}

#[test]
fn deterministic_shard_timers_order_fire_cancel_reset_and_do_not_leak() {
    let mut shard = Shard::<2>::new();
    let first = key(1, Some(1), 0);
    let second = key(1, None, 1);
    let other = key(2, None, 0);
    let deadline = Deadline::new(Timestamp::new(100));
    assert_eq!(
        shard.arm_timer(first, deadline),
        Ok(leas_net::runtime::TimerToken { key: first, seq: 1 })
    );
    let second_token = shard.arm_timer(second, deadline).expect("second");
    assert_eq!(
        shard.arm_timer(other, deadline).err(),
        Some(ShardError::Timer(TimerError::Full))
    );
    let rescheduled = shard
        .reschedule_timer(second, Deadline::new(Timestamp::new(50)))
        .expect("reschedule");
    assert!(rescheduled.seq > second_token.seq);
    assert_eq!(shard.cancel_timer(first), Ok(()));
    assert_eq!(
        shard.next_deadline(),
        Some(Deadline::new(Timestamp::new(50)))
    );

    let mut driver = FakeDriver {
        now: Timestamp::new(10),
        events: Vec::new(),
        parked: Vec::new(),
    };
    assert_eq!(shard.run_once(&mut driver), Ok(None));
    assert_eq!(driver.parked, vec![Some(Deadline::new(Timestamp::new(50)))]);

    driver.now = Timestamp::new(50);
    let mut observed_now = Timestamp::ZERO;
    let turns = shard
        .run_until(&mut driver, 2, |now, event| {
            observed_now = now;
            assert!(matches!(event, ShardEvent::Timeout(key) if key == second));
            false
        })
        .expect("run");
    assert_eq!(turns, 1);
    assert_eq!(observed_now, Timestamp::new(50));
    assert_eq!(shard.fired(), 1);

    // A fresh timer for connection 2 can be reset away without leak.
    let conn_two = ConnId::new(2).expect("conn");
    shard
        .arm_timer(
            TimerKey::new(conn_two, None, 0),
            Deadline::new(Timestamp::new(200)),
        )
        .expect("arm conn 2");
    assert_eq!(shard.reset_connection(conn_two), 1);
    assert_eq!(shard.next_deadline(), None);
    for cycle in 1..=64_u64 {
        let conn = ConnId::new(cycle + 10).expect("conn");
        let timer_key = TimerKey::new(conn, None, 0);
        shard
            .arm_timer(timer_key, Deadline::new(Timestamp::new(1000 + cycle)))
            .expect("arm cycle");
        driver.now = Timestamp::new(1000 + cycle);
        let fired = shard.fire_due(driver.now()).expect("fire");
        assert_eq!(fired, Some(timer_key));
        assert_eq!(shard.reset_connection(conn), 0);
    }
    assert_eq!(shard.next_deadline(), None);
    assert_eq!(shard.run_once(&mut driver), Ok(None));
}

#[test]
fn real_compio_timer_short_bounded_expiry_feeds_explicit_now() {
    let runtime = ShardRuntime::new().expect("runtime");
    let mut shard = Shard::<4>::new();
    let start = runtime.now();
    let deadline = Deadline::after(start, 1_000_000).expect("1ms deadline");
    let timer_key = key(1, None, 0);
    shard.arm_timer(timer_key, deadline).expect("arm");
    runtime.block_on(async {
        sleep_ns(2_000_000).await;
    });
    let elapsed = runtime.now();
    assert!(elapsed >= deadline.at());
    assert!(
        elapsed.as_nanos() < 5_000_000_000,
        "bounded sleep must not hang"
    );
    assert_eq!(shard.fire_due(elapsed).expect("fire"), Some(timer_key));
    assert_eq!(shard.now(), elapsed);
    assert_eq!(shard.next_deadline(), None);
}
