mod support;

use leas_net::contract::{ConnCtx, ConnId, StepFlags, Timestamp};
use leas_net::health::HealthCounters;
use leas_net_lab::runner::{RunReport, Runner};
use leas_net_lab::scenario::{Expectation, Scenario};
use leas_net_lab::verdict::{Verdict, VerdictReason};
use support::{FixtureLayer, fixture_buffers, test_credits, view};

fn run(
    seed: u64,
    deadline_after: Option<u64>,
) -> (RunReport, Vec<leas_net_lab::trace::TraceEntry>) {
    let mut scenario = Scenario::new(seed);
    scenario.expectation = Expectation {
        min_produced: 8,
        max_produced: 8,
        disposition: Some(leas_net::contract::Disposition::Progress),
        required_event: Some(leas_net::health::HealthKind::Progress),
    };
    let mut runner = Runner::new(scenario).expect("scenario");
    let mut layer = deadline_after.map_or_else(FixtureLayer::new, |delay| {
        FixtureLayer::new().with_deadline_after(delay)
    });
    let mut conn = ConnCtx::new(ConnId::new(1).expect("conn"), 0_u32);
    let mut counters = HealthCounters::new();
    let (mut out, mut actions, mut events) = fixture_buffers();
    for (now_ns, bytes) in [(0_u64, &b"abcd"[..]), (5, &b"efgh"[..])] {
        runner
            .drive_step(
                Timestamp::new(now_ns),
                &mut layer,
                &mut conn,
                None,
                view(bytes),
                StepFlags::from_bits(StepFlags::READABLE),
                test_credits(),
                &mut out,
                &mut actions,
                &mut events,
                &mut counters,
            )
            .expect("step");
    }
    let report = runner.finish();
    let entries = runner.trace().entries().to_vec();
    (report, entries)
}

#[test]
fn identical_seed_and_config_produce_identical_trace_and_verdict() {
    let (left, left_entries) = run(77, None);
    let (right, right_entries) = run(77, None);
    assert_eq!(left, right);
    assert_eq!(left_entries, right_entries);
    assert_eq!(left.verdict, Verdict::Pass);
    assert_eq!(left.reason, VerdictReason::ExpectationMet);
    assert_eq!(left_entries.len(), 2);
    assert_eq!(left_entries[0].timestamp, Timestamp::ZERO);
    assert_eq!(left_entries[1].timestamp, Timestamp::new(5));
}

#[test]
fn huge_scenario_step_limit_uses_bounded_trace_capacity() {
    let mut scenario = Scenario::new(1);
    scenario.max_steps = u32::MAX;
    let runner = Runner::new(scenario).expect("scenario");
    assert_eq!(
        runner.trace().capacity(),
        leas_net_lab::trace::MAX_TRACE_CAPACITY
    );
}

#[test]
fn changed_seed_changes_trace_hash() {
    let (left, _) = run(77, None);
    let (right, _) = run(78, None);
    assert_ne!(left.trace_hash, right.trace_hash);
    assert_eq!(left.verdict, Verdict::Pass);
    assert_eq!(right.verdict, Verdict::Pass);
}

#[test]
fn virtual_deadline_hours_ahead_fires_without_wall_sleep() {
    let six_hours = 6 * 60 * 60 * 1_000_000_000_u64;
    let mut scenario = Scenario::new(5);
    scenario.expectation = Expectation {
        min_produced: 0,
        max_produced: 0,
        disposition: Some(leas_net::contract::Disposition::LocalLimit),
        required_event: Some(leas_net::health::HealthKind::Timeout),
    };
    let mut runner = Runner::new(scenario).expect("scenario");
    let mut layer = FixtureLayer::new().with_deadline_after(six_hours);
    let mut conn = ConnCtx::new(ConnId::new(2).expect("conn"), 0_u32);
    let mut counters = HealthCounters::new();
    let (mut out, mut actions, mut events) = fixture_buffers();
    runner
        .drive_step(
            Timestamp::ZERO,
            &mut layer,
            &mut conn,
            None,
            view(b""),
            StepFlags::from_bits(StepFlags::READABLE),
            test_credits(),
            &mut out,
            &mut actions,
            &mut events,
            &mut counters,
        )
        .expect("initial");
    let fired = runner
        .advance_to(Timestamp::new(six_hours))
        .expect("advance six hours");
    assert_eq!(fired.len(), 1);
    let result = runner
        .drive_step(
            Timestamp::new(six_hours),
            &mut layer,
            &mut conn,
            None,
            view(b""),
            StepFlags::empty(),
            test_credits(),
            &mut out,
            &mut actions,
            &mut events,
            &mut counters,
        )
        .expect("timeout");
    assert_eq!(
        result.disposition,
        leas_net::contract::Disposition::LocalLimit
    );
    assert_eq!(result.events, 1);
    let report = runner.finish();
    assert_eq!(report.verdict, Verdict::Pass);
    assert_eq!(report.reason, VerdictReason::ExpectationMet);
}
