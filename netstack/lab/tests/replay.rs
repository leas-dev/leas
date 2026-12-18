mod support;

use leas_net::contract::{ConnCtx, ConnId, Disposition, StepFlags, Timestamp};
use leas_net::health::HealthCounters;
use leas_net_lab::runner::Runner;
use leas_net_lab::scenario::{Expectation, Scenario};
use leas_net_lab::trace::{MAX_TRACE_EVENTS, Trace, TraceEntry, TraceFull, replay};
use leas_net_lab::verdict::Verdict;
use support::{FixtureLayer, fixture_buffers, test_credits, view};

const fn trace_entry(seq: u64) -> TraceEntry {
    TraceEntry {
        seq,
        timestamp: Timestamp::new(seq),
        input_len: 0,
        consumed: 0,
        produced: 0,
        disposition: Disposition::Progress,
        next_deadline: None,
        actions: 0,
        error: false,
        events_total: 0,
        events: [None; MAX_TRACE_EVENTS],
    }
}

#[test]
fn replay_reproduces_verdict_and_detects_tampering() {
    let mut scenario = Scenario::new(19);
    scenario.expectation = Expectation {
        min_produced: 3,
        max_produced: 3,
        disposition: Some(Disposition::Progress),
        required_event: Some(leas_net::health::HealthKind::Progress),
    };
    let mut runner = Runner::new(scenario).expect("scenario");
    let mut layer = FixtureLayer::new();
    let mut conn = ConnCtx::new(ConnId::new(1).expect("conn"), 0_u32);
    let mut counters = HealthCounters::new();
    let (mut out, mut actions, mut events) = fixture_buffers();
    runner
        .drive_step(
            Timestamp::ZERO,
            &mut layer,
            &mut conn,
            None,
            view(b"abc"),
            StepFlags::from_bits(StepFlags::READABLE),
            test_credits(),
            &mut out,
            &mut actions,
            &mut events,
            &mut counters,
        )
        .expect("step");
    let report = runner.finish();
    assert_eq!(report.verdict, Verdict::Pass);
    let trace = runner.trace();
    let replayed = replay(trace);
    assert!(replayed.verified);
    assert_eq!(replayed.verdict, report.verdict);
    assert_eq!(replayed.trace_hash, report.trace_hash);

    let mut tampered = trace.clone();
    tampered.seed ^= 1;
    let broken = replay(&tampered);
    assert!(!broken.verified);
    assert_eq!(broken.verdict, Verdict::Error);
}

#[test]
fn trace_overflow_is_explicit_and_unfinalized_replay_errors() {
    let mut trace = Trace::new(3, 9, 1);
    assert!(trace.record(trace_entry(0)).is_ok());
    assert_eq!(trace.record(trace_entry(1)), Err(TraceFull));
    assert_eq!(trace.dropped(), 1);
    assert_eq!(trace.len(), 1);
    let replay_result = replay(&trace);
    assert!(!replay_result.verified);
    assert_eq!(replay_result.verdict, Verdict::Error);

    let mut finalized = Trace::new(3, 9, 2);
    finalized.record(trace_entry(0)).expect("record");
    let hash = finalized.finalize(Verdict::Inconclusive);
    assert_eq!(finalized.recorded_hash(), Some(hash));
    let result = replay(&finalized);
    assert!(result.verified);
    assert!(!result.overflowed);
    assert_eq!(result.verdict, Verdict::Inconclusive);

    let mut overflowed = Trace::new(3, 9, 1);
    overflowed.record(trace_entry(0)).expect("record");
    assert_eq!(overflowed.record(trace_entry(1)), Err(TraceFull));
    let hash = overflowed.finalize(Verdict::Pass);
    assert_eq!(overflowed.verdict(), Some(Verdict::Error));
    let result = replay(&overflowed);
    assert!(result.verified);
    assert!(result.overflowed);
    assert_eq!(result.verdict, Verdict::Error);
    assert_eq!(result.trace_hash, hash);
}
