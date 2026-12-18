//! Caller-owned bounded health event sink.

use super::counters::HealthCounters;
use super::event::HealthEvent;

/// Explicit failure when a health sink has no free slot.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct HealthSinkFull;

/// Fixed-capacity sink borrowed from the caller for one or more steps.
pub struct HealthSink<'a> {
    events: &'a mut [HealthEvent],
    len: usize,
    dropped: u32,
}

impl<'a> HealthSink<'a> {
    /// Wrap a caller slice as an empty sink.
    #[must_use]
    pub const fn new(events: &'a mut [HealthEvent]) -> Self {
        Self {
            events,
            len: 0,
            dropped: 0,
        }
    }

    /// Emit one event and record its kind in counters.
    pub fn emit(
        &mut self,
        event: HealthEvent,
        counters: &mut HealthCounters,
    ) -> Result<(), HealthSinkFull> {
        if self.len == self.events.len() {
            self.dropped = self.dropped.saturating_add(1);
            return Err(HealthSinkFull);
        }
        counters.record_event(&event);
        self.events[self.len] = event;
        self.len += 1;
        Ok(())
    }

    /// Number of events stored.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether no event has been stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the sink is full.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len == self.events.len()
    }

    /// Remaining capacity.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.events.len() - self.len
    }

    /// Stored events as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[HealthEvent] {
        &self.events[..self.len]
    }

    /// Number of emit attempts rejected because the sink was full.
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::{HealthSink, HealthSinkFull};
    use crate::contract::{ConnId, LayerId, Timestamp};
    use crate::health::{HealthCounters, HealthEvent, HealthKind};

    #[test]
    fn sink_full_is_explicit_and_never_silent() {
        let layer = LayerId::new(1).expect("layer");
        let conn = ConnId::new(1).expect("conn");
        let mut storage =
            [HealthEvent::new(layer, conn, 0, Timestamp::ZERO, HealthKind::Progress, 0); 2];
        let mut sink = HealthSink::new(&mut storage);
        let mut counters = HealthCounters::new();
        let first = HealthEvent::new(layer, conn, 0, Timestamp::new(1), HealthKind::Progress, 1);
        let second = HealthEvent::new(layer, conn, 1, Timestamp::new(2), HealthKind::Framing, 2);
        let third = HealthEvent::new(layer, conn, 2, Timestamp::new(3), HealthKind::Timeout, 3);
        sink.emit(first, &mut counters).expect("first");
        sink.emit(second, &mut counters).expect("second");
        assert!(sink.is_full());
        assert_eq!(sink.remaining(), 0);
        assert_eq!(sink.len(), 2);
        assert_eq!(sink.emit(third, &mut counters), Err(HealthSinkFull));
        assert_eq!(sink.dropped(), 1);
        assert_eq!(sink.as_slice(), &[first, second]);
        assert_eq!(counters.layer(layer).map(|c| c.framing), Some(1));
        assert_eq!(counters.layer(layer).map(|c| c.timeouts), Some(0));
    }

    #[test]
    fn events_preserve_seq_timestamp_and_metadata_only_fields() {
        let layer = LayerId::new(1).expect("layer");
        let conn = ConnId::new(7).expect("conn");
        let event = HealthEvent::new(layer, conn, 9, Timestamp::new(44), HealthKind::Stall, 5)
            .with_bytes(1200)
            .with_count(3)
            .with_rtt_ns(50);
        assert_eq!(event.seq, 9);
        assert_eq!(event.timestamp, Timestamp::new(44));
        assert_eq!(event.bytes, Some(1200));
        assert_eq!(event.count, Some(3));
        assert_eq!(event.rtt_ns, Some(50));
        assert_eq!(event.kind.code(), 2);
    }
}
