//! Mandatory typed per-layer health state.
//!
//! Health is always compiled into the core contract: layers emit metadata-only
//! [`event::HealthEvent`] records through a caller-owned [`sink::HealthSink`]
//! and update fixed [`counters::HealthCounters`]. No channel, task, or
//! formatting allocator is involved.

pub mod counters;
pub mod event;
pub mod sink;

pub use counters::{HealthCounters, LayerCounters, MAX_LAYER_COUNTERS};
pub use event::{HealthEvent, HealthKind};
pub use sink::{HealthSink, HealthSinkFull};

use crate::contract::{Deadline, Timestamp};

/// Derived health view from counters, typed events, progress stamp, and clock.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HealthSnapshot {
    /// Aggregate counters across active layers.
    pub total: LayerCounters,
    /// Number of layers that have executed at least one step or moved bytes.
    pub active_layers: usize,
    /// Whether the last progress stamp is older than the stall threshold.
    pub stalled: bool,
    /// Whether the configured deadline is due at `now`.
    pub deadline_due: bool,
    /// Kind of the last observed event, if any.
    pub last_kind: Option<HealthKind>,
    /// Number of events in the supplied slice.
    pub event_count: usize,
}

/// Derive a connection/flow health snapshot from state, events, and `now`.
#[must_use]
pub fn aggregate(
    counters: &HealthCounters,
    events: &[HealthEvent],
    last_progress: Timestamp,
    deadline: Option<Deadline>,
    now: Timestamp,
    stall_after_ns: u64,
) -> HealthSnapshot {
    let stalled = now.saturating_since(last_progress) >= stall_after_ns;
    let deadline_due = deadline.is_some_and(|value| value.is_due(now));
    HealthSnapshot {
        total: counters.total(),
        active_layers: counters.active_layers(),
        stalled,
        deadline_due,
        last_kind: events.last().map(|event| event.kind),
        event_count: events.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::{HealthCounters, HealthEvent, HealthKind, HealthSnapshot, aggregate};
    use crate::contract::{ConnId, Deadline, LayerId, Timestamp};

    #[test]
    fn aggregate_derives_stall_timeout_and_attribution_from_typed_state() {
        let layer = LayerId::new(1).expect("layer");
        let conn = ConnId::new(1).expect("conn");
        let mut counters = HealthCounters::new();
        let progress =
            HealthEvent::new(layer, conn, 0, Timestamp::new(10), HealthKind::Progress, 1);
        let timeout = HealthEvent::new(layer, conn, 1, Timestamp::new(60), HealthKind::Timeout, 8);
        let events = [progress, timeout];
        counters.record_step(layer, 4, 4);
        for event in &events {
            counters.record_event(event);
        }
        let deadline = Deadline::after(Timestamp::new(50), 10);
        let snapshot: HealthSnapshot = aggregate(
            &counters,
            &events,
            Timestamp::new(10),
            deadline,
            Timestamp::new(61),
            50,
        );
        assert!(snapshot.stalled);
        assert!(snapshot.deadline_due);
        assert_eq!(snapshot.last_kind, Some(HealthKind::Timeout));
        assert_eq!(snapshot.event_count, 2);
        assert_eq!(snapshot.active_layers, 1);
        assert_eq!(snapshot.total.timeouts, 1);

        let healthy = aggregate(
            &counters,
            &events,
            Timestamp::new(60),
            None,
            Timestamp::new(61),
            50,
        );
        assert!(!healthy.stalled);
        assert!(!healthy.deadline_due);
    }
}
