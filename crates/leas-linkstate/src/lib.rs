//! Pure link lifecycle, evidence, rank, scope and pair-gate law.
//!
//! `leas-db` maps stored rows into these facts and persists the derived
//! `link_state`; the binary maps native capability and probe outcomes. This
//! crate performs no I/O and allocates nothing.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod event;
pub mod facts;
pub mod gate;
pub mod projection;
pub mod rank;
pub mod scope;
pub mod state;

pub use event::{Applied, ChangeSet, EndpointEvent, LinkEvent, ProtocolEvent, TransitionError};
pub use facts::{
    DialTarget, EndpointFacts, FailureCause, FailureFact, FailureKind, FailurePair, FailureStage,
    L4Family, LinkFacts, LinkKey, Measurement, MeasurementKind, ProtocolFacts, ReasonCode, Ring,
    SourceKey, Testability, TestabilityKind, Verdict,
};
pub use gate::{FailureInput, GateDecision, GateEvent, PairClass, Relation};
pub use projection::LinkView;
pub use rank::{EndpointTerms, RankKey};
pub use scope::{BatchTarget, LinkDomain, StateMask};
pub use state::{EvidenceClass, State};
