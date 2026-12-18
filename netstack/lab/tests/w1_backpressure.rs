#![cfg(feature = "compio-tests")]
mod support;

use leas_net::contract::{ConnCtx, ConnId, Credits, Disposition, StepFlags, Timestamp};
use leas_net::health::{HealthCounters, HealthEvent, HealthKind, HealthSink, HealthSinkFull};
use leas_net::runtime::slot::{ConnSlotTable, FlowSlotTable, SlotError};
use leas_net_lab::runner::Runner;
use leas_net_lab::scenario::{Expectation, Scenario};
use leas_net_lab::verdict::Verdict;
use support::{FixtureLayer, test_credits, view};

#[test]
fn output_backpressure_preserves_input_and_retry_has_no_loss_or_duplication() {
    let mut scenario = Scenario::new(41);
    scenario.expectation = Expectation {
        min_produced: 8,
        max_produced: 8,
        disposition: Some(Disposition::Progress),
        required_event: Some(HealthKind::Progress),
    };
    let mut runner = Runner::new(scenario).expect("runner");
    let mut layer = FixtureLayer::new();
    let mut conn = ConnCtx::new(ConnId::new(1).expect("conn"), 0_u32);
    let mut counters = HealthCounters::new();
    let mut actions = [0_u8; 4];
    let mut events = [HealthEvent::new(
        leas_net::contract::LayerId::new(1).expect("layer"),
        conn.conn_id(),
        0,
        Timestamp::ZERO,
        HealthKind::Progress,
        0,
    ); 4];
    let mut out = [0_u8; 3];
    let payload = b"abcdefgh";

    let mut remaining: &[u8] = payload;
    let mut assembled = [0_u8; 8];
    let mut total = 0_usize;
    let mut step_index = 0_u64;
    let mut last_disposition = Disposition::Partial;
    while !remaining.is_empty() {
        let result = runner
            .drive_step(
                Timestamp::new(step_index),
                &mut layer,
                &mut conn,
                None,
                view(remaining),
                StepFlags::from_bits(StepFlags::READABLE),
                test_credits(),
                &mut out,
                &mut actions,
                &mut events,
                &mut counters,
            )
            .expect("step");
        assert_eq!(result.consumed, result.produced);
        assert!(result.produced <= out.len());
        assert!(result.consumed > 0);
        assert_eq!(&out[..result.produced], &remaining[..result.consumed]);
        assembled[total..total + result.produced].copy_from_slice(&out[..result.produced]);
        total += result.produced;
        remaining = &remaining[result.consumed..];
        last_disposition = result.disposition;
        step_index += 1;
    }
    assert_eq!(total, 8);
    assert_eq!(&assembled, payload);
    assert_eq!(last_disposition, Disposition::Progress);
    assert_eq!(runner.trace().len(), 3);
    assert_eq!(runner.finish().verdict, Verdict::Pass);
}

#[test]
fn credits_and_bounded_resources_report_typed_backpressure() {
    let mut credits = Credits::new(2);
    assert!(credits.try_consume(3).is_err());
    assert_eq!(credits.available(), 2);

    let mut conn_slots = ConnSlotTable::<u32, 1>::new();
    let handle = conn_slots.alloc(1_u32).expect("conn slot");
    assert_eq!(conn_slots.alloc(2).err(), Some(SlotError::Exhausted));
    conn_slots.release(handle).expect("release");
    let reused = conn_slots.alloc(3).expect("reused");
    assert_eq!(conn_slots.get_mut(handle).err(), Some(SlotError::Stale));
    assert_eq!(*conn_slots.get_mut(reused).expect("ctx").state(), 3);

    let mut flow_slots = FlowSlotTable::<u32, 1>::new();
    let conn_id = ConnId::new(1).expect("conn");
    let flow = flow_slots
        .alloc(conn_id, Timestamp::ZERO, 7_u32)
        .expect("flow");
    assert_eq!(
        flow_slots.alloc(conn_id, Timestamp::ZERO, 8).err(),
        Some(SlotError::Exhausted)
    );
    flow_slots.release(flow).expect("release");

    let layer = leas_net::contract::LayerId::new(1).expect("layer");
    let mut storage =
        [HealthEvent::new(layer, conn_id, 0, Timestamp::ZERO, HealthKind::Progress, 0); 1];
    let mut sink = HealthSink::new(&mut storage);
    let mut counters = HealthCounters::new();
    let event = HealthEvent::new(layer, conn_id, 0, Timestamp::ZERO, HealthKind::Stall, 2);
    sink.emit(event, &mut counters).expect("first");
    assert_eq!(sink.emit(event, &mut counters), Err(HealthSinkFull));
    assert_eq!(sink.dropped(), 1);
    assert!(sink.is_full());
}
