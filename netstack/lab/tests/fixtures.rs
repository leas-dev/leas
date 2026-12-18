mod support;

use leas_net::contract::{ConnCtx, ConnId, Credits, Disposition, StepFlags, Timestamp};
use leas_net::health::HealthCounters;
use leas_net_lab::runner::Runner;
use leas_net_lab::scenario::{Expectation, Scenario};
use leas_net_lab::verdict::{Verdict, VerdictReason};
use support::{FixtureLayer, fixture_buffers, test_credits, view};

#[test]
fn fixture_layer_runs_through_public_lab_runner() {
    let mut scenario = Scenario::new(11);
    scenario.expectation = Expectation {
        min_produced: 5,
        max_produced: 5,
        disposition: Some(Disposition::Progress),
        required_event: Some(leas_net::health::HealthKind::Progress),
    };
    let mut runner = Runner::new(scenario).expect("scenario");
    let mut layer = FixtureLayer::new();
    let mut conn = ConnCtx::new(ConnId::new(1).expect("conn"), 0_u32);
    let mut counters = HealthCounters::new();
    let (mut out, mut actions, mut events) = fixture_buffers();
    let result = runner
        .drive_step(
            Timestamp::ZERO,
            &mut layer,
            &mut conn,
            None,
            view(b"hello"),
            StepFlags::from_bits(StepFlags::READABLE),
            test_credits(),
            &mut out,
            &mut actions,
            &mut events,
            &mut counters,
        )
        .expect("step");
    assert_eq!(result.consumed, 5);
    assert_eq!(result.produced, 5);
    assert_eq!(result.disposition, Disposition::Progress);
    assert_eq!(result.actions, 1);
    assert_eq!(result.events, 1);
    assert_eq!(*conn.state(), 1);
    assert_eq!(runner.trace().len(), 1);
    let report = runner.finish();
    assert_eq!(report.verdict, Verdict::Pass);
    assert_eq!(report.reason, VerdictReason::ExpectationMet);
    assert_eq!(report.steps, 1);
    assert_ne!(report.trace_hash, 0);
    let replay = leas_net_lab::trace::replay(runner.trace());
    assert!(replay.verified);
    assert_eq!(replay.verdict, Verdict::Pass);
    let _ = Credits::new(0);
}
