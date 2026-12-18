//! Fixed-size per-layer counters and deltas.

use super::event::{HealthEvent, HealthKind};
use crate::contract::{LayerId, MAX_LAYERS};

/// Number of per-layer counter slots.
pub const MAX_LAYER_COUNTERS: usize = MAX_LAYERS as usize;

/// Counters for one layer.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct LayerCounters {
    /// Steps executed.
    pub steps: u64,
    /// Input bytes consumed.
    pub bytes_in: u64,
    /// Output bytes produced.
    pub bytes_out: u64,
    /// Progress events or observations.
    pub progress: u64,
    /// Stall observations.
    pub stalls: u64,
    /// Retransmissions.
    pub retransmits: u64,
    /// Loss observations.
    pub losses: u64,
    /// Flow-control blocks.
    pub flow_control: u64,
    /// Framing events/errors.
    pub framing: u64,
    /// Authentication events/errors.
    pub auth: u64,
    /// Timeout events.
    pub timeouts: u64,
    /// Reset events.
    pub resets: u64,
    /// Local limit outcomes.
    pub local_limits: u64,
    /// Peer-reported errors.
    pub peer_errors: u64,
    /// Protocol errors.
    pub protocol_errors: u64,
}

impl LayerCounters {
    /// All-zero counters.
    pub const ZERO: Self = Self {
        steps: 0,
        bytes_in: 0,
        bytes_out: 0,
        progress: 0,
        stalls: 0,
        retransmits: 0,
        losses: 0,
        flow_control: 0,
        framing: 0,
        auth: 0,
        timeouts: 0,
        resets: 0,
        local_limits: 0,
        peer_errors: 0,
        protocol_errors: 0,
    };

    /// Record one step's byte counts.
    pub const fn record_step(&mut self, consumed: usize, produced: usize) {
        self.steps = self.steps.saturating_add(1);
        self.bytes_in = self.bytes_in.saturating_add(consumed as u64);
        self.bytes_out = self.bytes_out.saturating_add(produced as u64);
    }

    /// Increment the counter corresponding to one event kind.
    pub const fn record_kind(&mut self, kind: HealthKind) {
        match kind {
            HealthKind::Progress => self.progress = self.progress.saturating_add(1),
            HealthKind::Stall => self.stalls = self.stalls.saturating_add(1),
            HealthKind::Retransmit => self.retransmits = self.retransmits.saturating_add(1),
            HealthKind::Loss => self.losses = self.losses.saturating_add(1),
            HealthKind::FlowControl => self.flow_control = self.flow_control.saturating_add(1),
            HealthKind::Framing => self.framing = self.framing.saturating_add(1),
            HealthKind::Auth => self.auth = self.auth.saturating_add(1),
            HealthKind::Timeout => self.timeouts = self.timeouts.saturating_add(1),
            HealthKind::Reset => self.resets = self.resets.saturating_add(1),
            HealthKind::LocalLimit => self.local_limits = self.local_limits.saturating_add(1),
            HealthKind::PeerError => self.peer_errors = self.peer_errors.saturating_add(1),
            HealthKind::ProtocolError => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
            }
        }
    }

    /// Saturating counter difference from an earlier snapshot.
    #[must_use]
    pub const fn delta_since(self, previous: Self) -> Self {
        Self {
            steps: self.steps.saturating_sub(previous.steps),
            bytes_in: self.bytes_in.saturating_sub(previous.bytes_in),
            bytes_out: self.bytes_out.saturating_sub(previous.bytes_out),
            progress: self.progress.saturating_sub(previous.progress),
            stalls: self.stalls.saturating_sub(previous.stalls),
            retransmits: self.retransmits.saturating_sub(previous.retransmits),
            losses: self.losses.saturating_sub(previous.losses),
            flow_control: self.flow_control.saturating_sub(previous.flow_control),
            framing: self.framing.saturating_sub(previous.framing),
            auth: self.auth.saturating_sub(previous.auth),
            timeouts: self.timeouts.saturating_sub(previous.timeouts),
            resets: self.resets.saturating_sub(previous.resets),
            local_limits: self.local_limits.saturating_sub(previous.local_limits),
            peer_errors: self.peer_errors.saturating_sub(previous.peer_errors),
            protocol_errors: self
                .protocol_errors
                .saturating_sub(previous.protocol_errors),
        }
    }

    /// Saturating addition of another counter set into this one.
    pub const fn add_assign_saturating(&mut self, other: Self) {
        self.steps = self.steps.saturating_add(other.steps);
        self.bytes_in = self.bytes_in.saturating_add(other.bytes_in);
        self.bytes_out = self.bytes_out.saturating_add(other.bytes_out);
        self.progress = self.progress.saturating_add(other.progress);
        self.stalls = self.stalls.saturating_add(other.stalls);
        self.retransmits = self.retransmits.saturating_add(other.retransmits);
        self.losses = self.losses.saturating_add(other.losses);
        self.flow_control = self.flow_control.saturating_add(other.flow_control);
        self.framing = self.framing.saturating_add(other.framing);
        self.auth = self.auth.saturating_add(other.auth);
        self.timeouts = self.timeouts.saturating_add(other.timeouts);
        self.resets = self.resets.saturating_add(other.resets);
        self.local_limits = self.local_limits.saturating_add(other.local_limits);
        self.peer_errors = self.peer_errors.saturating_add(other.peer_errors);
        self.protocol_errors = self.protocol_errors.saturating_add(other.protocol_errors);
    }

    /// Total error-class observations across categories.
    #[must_use]
    pub const fn error_total(self) -> u64 {
        self.stalls
            .saturating_add(self.losses)
            .saturating_add(self.framing)
            .saturating_add(self.auth)
            .saturating_add(self.timeouts)
            .saturating_add(self.resets)
            .saturating_add(self.local_limits)
            .saturating_add(self.peer_errors)
            .saturating_add(self.protocol_errors)
    }
}

/// Fixed array of per-layer counters.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HealthCounters {
    layers: [LayerCounters; MAX_LAYER_COUNTERS],
}

impl Default for HealthCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl HealthCounters {
    /// All-zero counters.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            layers: [LayerCounters::ZERO; MAX_LAYER_COUNTERS],
        }
    }

    /// Mutable counters for one layer.
    pub fn layer_mut(&mut self, layer: LayerId) -> Option<&mut LayerCounters> {
        self.layers.get_mut(layer.index())
    }

    /// Read counters for one layer.
    #[must_use]
    pub fn layer(&self, layer: LayerId) -> Option<&LayerCounters> {
        self.layers.get(layer.index())
    }

    /// Record a typed health event.
    pub fn record_event(&mut self, event: &HealthEvent) {
        if let Some(counters) = self.layer_mut(event.layer) {
            counters.record_kind(event.kind);
        }
    }

    /// Record one step's byte counts for a layer.
    pub fn record_step(&mut self, layer: LayerId, consumed: usize, produced: usize) {
        if let Some(counters) = self.layer_mut(layer) {
            counters.record_step(consumed, produced);
        }
    }

    /// Return counters that changed between `previous` and `self`.
    #[must_use]
    pub fn delta_since(&self, previous: &Self) -> Self {
        let mut layers = [LayerCounters::ZERO; MAX_LAYER_COUNTERS];
        for (index, slot) in layers.iter_mut().enumerate() {
            *slot = self.layers[index].delta_since(previous.layers[index]);
        }
        Self { layers }
    }

    /// Sum all layers with saturation.
    #[must_use]
    pub fn total(&self) -> LayerCounters {
        let mut total = LayerCounters::ZERO;
        for counters in &self.layers {
            total.add_assign_saturating(*counters);
        }
        total
    }

    /// Number of layers with at least one recorded step or byte.
    #[must_use]
    pub fn active_layers(&self) -> usize {
        self.layers
            .iter()
            .filter(|counters| {
                counters.steps > 0 || counters.bytes_in > 0 || counters.bytes_out > 0
            })
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::{HealthCounters, LayerCounters};
    use crate::contract::{ConnId, LayerId, Timestamp};
    use crate::health::{HealthEvent, HealthKind};

    #[test]
    fn counters_attribute_events_and_deltas_per_layer() {
        let layer_a = LayerId::new(1).expect("layer");
        let layer_b = LayerId::new(2).expect("layer");
        let conn = ConnId::new(1).expect("conn");
        let mut counters = HealthCounters::new();
        let previous = counters;
        counters.record_step(layer_a, 10, 4);
        counters.record_event(&HealthEvent::new(
            layer_a,
            conn,
            0,
            Timestamp::new(1),
            HealthKind::Progress,
            1,
        ));
        counters.record_event(&HealthEvent::new(
            layer_b,
            conn,
            0,
            Timestamp::new(2),
            HealthKind::ProtocolError,
            2,
        ));
        let delta = counters.delta_since(&previous);
        assert_eq!(delta.layer(layer_a).map(|c| c.steps), Some(1));
        assert_eq!(delta.layer(layer_a).map(|c| c.bytes_in), Some(10));
        assert_eq!(delta.layer(layer_a).map(|c| c.bytes_out), Some(4));
        assert_eq!(delta.layer(layer_a).map(|c| c.progress), Some(1));
        assert_eq!(delta.layer(layer_b).map(|c| c.protocol_errors), Some(1));
        assert_eq!(delta.active_layers(), 1);
        assert_eq!(counters.total().error_total(), 1);
        assert_eq!(LayerCounters::ZERO.error_total(), 0);
    }
}
