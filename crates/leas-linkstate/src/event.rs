//! The only mutation surface: events change facts and report semantic changes.

use core::fmt;

use bitflags::bitflags;

use crate::facts::{
    EndpointFacts, FailureFact, FailureKind, LinkFacts, Measurement, MeasurementKind,
    ProtocolFacts, Testability,
};

/// A closed failure for an invalid persisted value or event precondition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionError {
    UnknownState(u8),
    UnknownEvidenceClass(u8),
    UnknownL4(u8),
    InvalidDialTarget,
    UnknownMeasurement(u8),
    UnknownFailureKind(u8),
    UnknownFailureStage(u8),
    UnknownFailureCause(u8),
    UnknownVerdict(u8),
    UnknownTestability(u8),
    InvalidTestability,
    InvalidRing,
    FastEventOnRealFailure,
}

impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownState(value) => write!(f, "unknown link state {value}"),
            Self::UnknownEvidenceClass(value) => write!(f, "unknown evidence class {value}"),
            Self::UnknownL4(value) => write!(f, "unknown L4 family {value}"),
            Self::InvalidDialTarget => f.write_str("dial target has port zero"),
            Self::UnknownMeasurement(value) => write!(f, "unknown measurement kind {value}"),
            Self::UnknownFailureKind(value) => write!(f, "unknown failure kind {value}"),
            Self::UnknownFailureStage(value) => write!(f, "unknown failure stage {value}"),
            Self::UnknownFailureCause(value) => write!(f, "unknown failure cause {value}"),
            Self::UnknownVerdict(value) => write!(f, "unknown verdict {value}"),
            Self::UnknownTestability(value) => write!(f, "unknown testability {value}"),
            Self::InvalidTestability => f.write_str("testable protocol carries a reason"),
            Self::InvalidRing => f.write_str("stability ring violates its bounds"),
            Self::FastEventOnRealFailure => {
                f.write_str("fast event cannot clear a real/name failure")
            }
        }
    }
}

impl core::error::Error for TransitionError {}

bitflags! {
    /// Semantic changes, not storage groups. `leas-db` maps these to its
    /// prepared columns once.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ChangeSet: u8 {
        const REAL = 1 << 0;
        const FAST = 1 << 1;
        const ERROR = 1 << 2;
        const PURGE = 1 << 3;
        const RING = 1 << 4;
        const SEEN = 1 << 5;
    }
}

/// An applied event and its semantic changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied<F> {
    pub facts: F,
    pub change: ChangeSet,
}

impl<F> Applied<F> {
    const fn unchanged(facts: F) -> Self {
        Self {
            facts,
            change: ChangeSet::empty(),
        }
    }
}

impl ProtocolFacts {
    /// Apply a protocol event. `Imported` starts `Unknown`; the binary's
    /// capability pass writes the real verdict next.
    pub const fn apply(self, event: ProtocolEvent) -> Result<Applied<Self>, TransitionError> {
        match event {
            ProtocolEvent::Imported { weight } => Ok(Applied {
                facts: Self::new(self.key(), Testability::unknown(), weight),
                change: ChangeSet::empty(),
            }),
            ProtocolEvent::CapabilityChanged { testability } => Ok(Applied {
                facts: Self::new(self.key(), testability, self.weight()),
                change: ChangeSet::empty(),
            }),
        }
    }
}

impl EndpointFacts {
    pub const fn apply(self, event: EndpointEvent) -> Result<Applied<Self>, TransitionError> {
        match event {
            EndpointEvent::Imported { dns_unresolved } => Ok(Applied {
                facts: Self::new(self.key(), dns_unresolved),
                change: ChangeSet::empty(),
            }),
            EndpointEvent::DnsResolved => Ok(Applied {
                facts: Self::new(self.key(), false),
                change: ChangeSet::empty(),
            }),
            EndpointEvent::DnsFailed => Ok(Applied {
                facts: Self::new(self.key(), true),
                change: ChangeSet::empty(),
            }),
        }
    }
}

impl LinkFacts {
    /// Apply a link event. Invalid events are rejected for this link only.
    pub fn apply(self, event: LinkEvent) -> Result<Applied<Self>, TransitionError> {
        match event {
            LinkEvent::Imported { seen_secs } => {
                let (seen_secs, changed) = newer_seen(self.seen_secs(), seen_secs);
                let mut facts = self;
                facts.seen_secs = seen_secs;
                Ok(Applied {
                    facts,
                    change: if changed {
                        ChangeSet::SEEN
                    } else {
                        ChangeSet::empty()
                    },
                })
            }
            LinkEvent::FastOk { delay_ms } => {
                let clear_failure = self
                    .failure()
                    .is_some_and(|failure| failure.kind() == FailureKind::Fast);
                let mut facts = self;
                facts.measurement = Some(Measurement::new(MeasurementKind::Fast, delay_ms));
                if clear_failure {
                    facts.failure = None;
                }
                Ok(Applied {
                    facts,
                    change: ChangeSet::FAST
                        | if clear_failure {
                            ChangeSet::ERROR
                        } else {
                            ChangeSet::empty()
                        },
                })
            }
            LinkEvent::FastFail { failure } => {
                if failure.kind() != FailureKind::Fast {
                    return Err(TransitionError::FastEventOnRealFailure);
                }
                let mut facts = self;
                facts.failure = Some(failure);
                Ok(Applied {
                    facts,
                    change: ChangeSet::ERROR,
                })
            }
            LinkEvent::RealOk {
                delay_ms,
                seen_secs,
            } => {
                let (seen_secs, seen_changed) = newer_seen(self.seen_secs(), seen_secs);
                let mut facts = self;
                facts.ring = facts.ring.append(true);
                facts.measurement = Some(Measurement::new(MeasurementKind::Real, delay_ms));
                facts.failure = None;
                facts.purged = false;
                facts.seen_secs = seen_secs;
                Ok(Applied {
                    facts,
                    change: ChangeSet::REAL
                        | ChangeSet::ERROR
                        | ChangeSet::PURGE
                        | ChangeSet::RING
                        | if seen_changed {
                            ChangeSet::SEEN
                        } else {
                            ChangeSet::empty()
                        },
                })
            }
            LinkEvent::RealFail {
                failure,
                confirmed,
                seen_secs,
            } => {
                if failure.kind() == FailureKind::Fast {
                    return Err(TransitionError::FastEventOnRealFailure);
                }
                let (seen_secs, seen_changed) = newer_seen(self.seen_secs(), seen_secs);
                let mut facts = self;
                if confirmed {
                    facts.ring = facts.ring.append(false);
                }
                facts.failure = Some(failure);
                facts.seen_secs = seen_secs;
                Ok(Applied {
                    facts,
                    change: ChangeSet::ERROR
                        | ChangeSet::RING
                        | if seen_changed {
                            ChangeSet::SEEN
                        } else {
                            ChangeSet::empty()
                        },
                })
            }
            LinkEvent::PurgeVerdict => {
                let mut facts = self;
                facts.purged = true;
                Ok(Applied {
                    facts,
                    change: ChangeSet::PURGE,
                })
            }
            LinkEvent::ErrorTtlExpired => {
                let mut facts = self;
                facts.failure = None;
                Ok(Applied {
                    facts,
                    change: ChangeSet::ERROR,
                })
            }
            LinkEvent::UntestableMarked => {
                let mut facts = self;
                facts.untestable = true;
                Ok(Applied::unchanged(facts))
            }
        }
    }
}

const fn newer_seen(current: i64, candidate: i64) -> (i64, bool) {
    if candidate > current {
        (candidate, true)
    } else {
        (current, false)
    }
}

/// Protocol events. `Imported` never carries a capability verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolEvent {
    Imported { weight: u64 },
    CapabilityChanged { testability: Testability },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointEvent {
    Imported { dns_unresolved: bool },
    DnsResolved,
    DnsFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkEvent {
    Imported {
        seen_secs: i64,
    },
    FastOk {
        delay_ms: i32,
    },
    FastFail {
        failure: FailureFact,
    },
    RealOk {
        delay_ms: i32,
        seen_secs: i64,
    },
    RealFail {
        failure: FailureFact,
        confirmed: bool,
        seen_secs: i64,
    },
    PurgeVerdict,
    ErrorTtlExpired,
    UntestableMarked,
}

// The event surface is intentionally closed: no state-only event exists.
