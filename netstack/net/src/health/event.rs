//! Metadata-only health event vocabulary.

use crate::contract::{ConnId, FlowId, LayerId, Timestamp};

/// Event category emitted by a layer or adapter.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum HealthKind {
    /// Forward progress was observed.
    Progress,
    /// No progress within the configured threshold.
    Stall,
    /// A retransmission was sent or detected.
    Retransmit,
    /// A packet or frame was lost.
    Loss,
    /// Flow-control window or credit blocked progress.
    FlowControl,
    /// A framing boundary or malformed frame was observed.
    Framing,
    /// Authentication or authorization failed.
    Auth,
    /// A deadline or timeout fired.
    Timeout,
    /// A connection or flow was reset.
    Reset,
    /// A local capacity/budget limit stopped the operation.
    LocalLimit,
    /// The peer reported an error.
    PeerError,
    /// The protocol state machine rejected peer input.
    ProtocolError,
}

impl HealthKind {
    /// Stable numeric code for traces and external decoders.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Progress => 1,
            Self::Stall => 2,
            Self::Retransmit => 3,
            Self::Loss => 4,
            Self::FlowControl => 5,
            Self::Framing => 6,
            Self::Auth => 7,
            Self::Timeout => 8,
            Self::Reset => 9,
            Self::LocalLimit => 10,
            Self::PeerError => 11,
            Self::ProtocolError => 12,
        }
    }
}

/// Fixed-field health event. Contains no strings, payload bytes, or secrets.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct HealthEvent {
    /// Producing layer.
    pub layer: LayerId,
    /// Connection identifier.
    pub conn_id: ConnId,
    /// Optional flow identifier.
    pub flow_id: Option<FlowId>,
    /// Per-context event sequence.
    pub seq: u64,
    /// Event timestamp.
    pub timestamp: Timestamp,
    /// Event category.
    pub kind: HealthKind,
    /// Layer-specific stable code.
    pub code: u16,
    /// Optional byte count.
    pub bytes: Option<u32>,
    /// Optional item/event count.
    pub count: Option<u32>,
    /// Optional round-trip time in nanoseconds.
    pub rtt_ns: Option<u32>,
}

impl HealthEvent {
    /// Construct a metadata-only event.
    #[must_use]
    pub const fn new(
        layer: LayerId,
        conn_id: ConnId,
        seq: u64,
        timestamp: Timestamp,
        kind: HealthKind,
        code: u16,
    ) -> Self {
        Self {
            layer,
            conn_id,
            flow_id: None,
            seq,
            timestamp,
            kind,
            code,
            bytes: None,
            count: None,
            rtt_ns: None,
        }
    }

    /// Attach a flow identifier.
    #[must_use]
    pub const fn with_flow(mut self, flow_id: FlowId) -> Self {
        self.flow_id = Some(flow_id);
        self
    }

    /// Attach a byte count.
    #[must_use]
    pub const fn with_bytes(mut self, bytes: u32) -> Self {
        self.bytes = Some(bytes);
        self
    }

    /// Attach an item count.
    #[must_use]
    pub const fn with_count(mut self, count: u32) -> Self {
        self.count = Some(count);
        self
    }

    /// Attach an RTT measurement.
    #[must_use]
    pub const fn with_rtt_ns(mut self, rtt_ns: u32) -> Self {
        self.rtt_ns = Some(rtt_ns);
        self
    }
}
