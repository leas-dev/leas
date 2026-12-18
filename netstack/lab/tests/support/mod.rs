#![allow(dead_code)]

use leas_net::contract::{
    ActionSink, BufferView, ConnCtx, Credits, Deadline, Disposition, FlowCtx, Layer, LayerId,
    OutputSpan, StepError, StepFlags, StepInput, StepResult, Timestamp,
};
use leas_net::health::{HealthCounters, HealthEvent, HealthKind, HealthSink};

/// Public-contract-only fixture layer used by W0/W1 Lab tests.
pub struct FixtureLayer {
    layer: LayerId,
    deadline_after_ns: Option<u64>,
}

impl FixtureLayer {
    /// Create a fixture for layer 1.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            layer: LayerId::new(1).expect("layer 1"),
            deadline_after_ns: None,
        }
    }

    /// Request a deadline `delay_ns` after every non-timeout step.
    #[must_use]
    pub const fn with_deadline_after(mut self, delay_ns: u64) -> Self {
        self.deadline_after_ns = Some(delay_ns);
        self
    }
}

impl Default for FixtureLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl Layer for FixtureLayer {
    type ConnState = u32;
    type FlowState = u32;
    type Action = u8;
    type Error = StepError;

    fn step(
        &mut self,
        now: Timestamp,
        input: StepInput<'_>,
        conn: &mut ConnCtx<Self::ConnState>,
        _flow: Option<&mut FlowCtx<Self::FlowState>>,
        mut out: OutputSpan<'_>,
        actions: &mut ActionSink<'_, Self::Action>,
        events: &mut HealthSink<'_>,
        counters: &mut HealthCounters,
    ) -> StepResult<Self::Error> {
        conn.mark_step(now);
        let seq = conn.next_event_seq();
        if input.flags().contains(StepFlags::TIMEOUT) {
            let event =
                HealthEvent::new(self.layer, conn.conn_id(), seq, now, HealthKind::Timeout, 8);
            let _ = events.emit(event, counters);
            counters.record_step(self.layer, 0, 0);
            conn.set_deadline(None);
            return StepResult::new(0, 0, Disposition::LocalLimit, None);
        }
        if input.flags().contains(StepFlags::RESET) {
            let event =
                HealthEvent::new(self.layer, conn.conn_id(), seq, now, HealthKind::Reset, 9);
            let _ = events.emit(event, counters);
            counters.record_step(self.layer, 0, 0);
            conn.set_deadline(None);
            return StepResult::new(0, 0, Disposition::Reset, None);
        }
        let data = input.data();
        let self_state = conn.state_mut();
        *self_state = self_state.saturating_add(1);
        let written = out.write_prefix(data.as_slice());
        let consumed = written;
        let disposition = if written < data.len() {
            Disposition::Partial
        } else {
            Disposition::Progress
        };
        let event = HealthEvent::new(
            self.layer,
            conn.conn_id(),
            seq,
            now,
            HealthKind::Progress,
            1,
        )
        .with_bytes(u32::try_from(written).unwrap_or(u32::MAX));
        let _ = events.emit(event, counters);
        let _ = actions.push(1);
        counters.record_step(self.layer, consumed, written);
        if consumed > 0 {
            conn.note_progress(now);
        }
        let deadline = if input.flags().contains(StepFlags::END_OF_STREAM) {
            None
        } else if let Some(delay) = self.deadline_after_ns {
            Deadline::after(now, delay)
        } else {
            conn.deadline()
        };
        conn.set_deadline(deadline);
        StepResult::new(consumed, written, disposition, deadline)
    }
}

/// Convenience helper to create empty fixture outputs/events/actions.
pub const fn fixture_buffers() -> ([u8; 64], [u8; 4], [HealthEvent; 4]) {
    let placeholder_layer = LayerId::new(1).expect("layer");
    let placeholder_conn = leas_net::contract::ConnId::new(1).expect("conn");
    let events = [HealthEvent::new(
        placeholder_layer,
        placeholder_conn,
        0,
        Timestamp::ZERO,
        HealthKind::Progress,
        0,
    ); 4];
    ([0_u8; 64], [0_u8; 4], events)
}

/// Build a default input view for tests.
#[must_use]
pub const fn input_flags_readable() -> StepFlags {
    StepFlags::from_bits(StepFlags::READABLE)
}

/// Empty credits helper.
#[must_use]
pub const fn test_credits() -> Credits {
    Credits::new(1024)
}

/// Borrow bytes as a `BufferView`.
#[must_use]
pub const fn view(bytes: &[u8]) -> BufferView<'_> {
    BufferView::new(bytes)
}
