//! The pair-test gate: relation plus probe event, no endpoint-wide shortcut.

use crate::facts::{FailureCause, FailureStage, Verdict};

/// How the two probes' pinned targets relate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Relation {
    /// Identical pinned `DialTarget`.
    Same,
    /// Address sets or ports intersect, but the target is not identical.
    Intersects,
    /// No address, port or L4 overlap.
    Disjoint,
    /// The data needed to decide is absent.
    Unknown,
}

/// The pair's structural class. The gate never re-derives it from endpoint
/// state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PairClass {
    R1,
    R2,
    R3,
    R4,
    R5,
    R6,
    R7,
    R8,
    R9,
    XL4,
    XMixed,
    XFront,
    XFallback,
    XUnknown,
    XDevice,
}

/// What the first probe reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateEvent {
    Success,
    Failure(FailureInput),
    /// The local engine refused the config before dialling.
    LocalRefusal,
}

/// The failure dimensions the table reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureInput {
    stage: FailureStage,
    cause: FailureCause,
    transport_failed: bool,
    verdict: Verdict,
}

impl FailureInput {
    #[must_use]
    pub const fn new(
        stage: FailureStage,
        cause: FailureCause,
        transport_failed: bool,
        verdict: Verdict,
    ) -> Self {
        Self {
            stage,
            cause,
            transport_failed,
            verdict,
        }
    }

    #[must_use]
    pub const fn stage(self) -> FailureStage {
        self.stage
    }

    #[must_use]
    pub const fn cause(self) -> FailureCause {
        self.cause
    }

    #[must_use]
    pub const fn transport_failed(self) -> bool {
        self.transport_failed
    }

    #[must_use]
    pub const fn verdict(self) -> Verdict {
        self.verdict
    }
}

/// What to do with the sibling config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GateDecision {
    /// Keep it, do not run it.
    Keep,
    /// Keep it and run the second probe.
    Test,
    /// Drop it from this run.
    Drop,
}

impl GateDecision {
    #[must_use]
    pub const fn keeps(self) -> bool {
        !matches!(self, Self::Drop)
    }

    #[must_use]
    pub const fn tests(self) -> bool {
        matches!(self, Self::Test)
    }
}

/// The pure pair decision. `Same` is the only relation that can drop a sibling;
/// every ambiguous relation tests.
#[must_use]
pub const fn gate(relation: Relation, pair: PairClass, event: GateEvent) -> GateDecision {
    if matches!(pair, PairClass::R1) {
        return GateDecision::Keep;
    }
    if !matches!(relation, Relation::Same) {
        return GateDecision::Test;
    }
    match event {
        GateEvent::Success => success(pair),
        GateEvent::LocalRefusal => local_refusal(pair),
        GateEvent::Failure(input) => failure(pair, input),
    }
}

const fn success(pair: PairClass) -> GateDecision {
    match pair {
        PairClass::R3 | PairClass::R4 => GateDecision::Drop,
        // R1 handled by the caller; the remaining rows are independent
        // or explicit exceptions and test the sibling.
        PairClass::R2
        | PairClass::R1
        | PairClass::R5
        | PairClass::R6
        | PairClass::R7
        | PairClass::R8
        | PairClass::R9
        | PairClass::XL4
        | PairClass::XMixed
        | PairClass::XFront
        | PairClass::XFallback
        | PairClass::XUnknown
        | PairClass::XDevice => GateDecision::Test,
    }
}

const fn local_refusal(pair: PairClass) -> GateDecision {
    match pair {
        PairClass::R2 => GateDecision::Drop,
        _ => GateDecision::Test,
    }
}

const fn failure(pair: PairClass, failure: FailureInput) -> GateDecision {
    if failure.transport_failed {
        return match pair {
            PairClass::R2 => GateDecision::Drop,
            _ => GateDecision::Test,
        };
    }
    match pair {
        PairClass::R2 => match failure.stage {
            FailureStage::Dial | FailureStage::Transport => GateDecision::Drop,
            FailureStage::Protocol | FailureStage::Target => GateDecision::Test,
        },
        PairClass::R3 | PairClass::R4 => match failure.stage {
            FailureStage::Dial | FailureStage::Target => GateDecision::Drop,
            FailureStage::Transport => GateDecision::Test,
            FailureStage::Protocol => {
                if failure.verdict.credential_rejected() {
                    GateDecision::Drop
                } else {
                    GateDecision::Test
                }
            }
        },
        _ => GateDecision::Test,
    }
}

#[cfg(test)]
mod tests {
    use super::{FailureInput, GateDecision, GateEvent, PairClass, Relation, gate};
    use crate::facts::{FailureCause, FailureStage, Verdict};

    const FAIL: GateEvent = GateEvent::Failure(FailureInput::new(
        FailureStage::Protocol,
        FailureCause::Framing,
        false,
        Verdict::NoVerdict,
    ));

    #[test]
    fn same_relation_success_follows_the_exclusive_shape_table() {
        assert_eq!(
            gate(Relation::Same, PairClass::R2, GateEvent::Success),
            GateDecision::Test
        );
        assert_eq!(
            gate(Relation::Same, PairClass::R3, GateEvent::Success),
            GateDecision::Drop
        );
        assert_eq!(
            gate(Relation::Same, PairClass::R4, GateEvent::Success),
            GateDecision::Drop
        );
        assert_eq!(
            gate(Relation::Same, PairClass::R5, GateEvent::Success),
            GateDecision::Test
        );
    }

    #[test]
    fn ambiguous_relations_always_test() {
        for relation in [Relation::Intersects, Relation::Disjoint, Relation::Unknown] {
            assert_eq!(
                gate(relation, PairClass::R3, GateEvent::Success),
                GateDecision::Test
            );
            assert_eq!(gate(relation, PairClass::R3, FAIL), GateDecision::Test);
        }
    }

    #[test]
    fn r2_drops_shared_stage_failures_but_tests_auth_and_target() {
        let dial = GateEvent::Failure(FailureInput::new(
            FailureStage::Dial,
            FailureCause::Timeout,
            true,
            Verdict::NoVerdict,
        ));
        assert_eq!(
            gate(Relation::Same, PairClass::R2, dial),
            GateDecision::Drop
        );
        let auth = GateEvent::Failure(FailureInput::new(
            FailureStage::Protocol,
            FailureCause::Config,
            false,
            Verdict::CredentialRejected,
        ));
        assert_eq!(
            gate(Relation::Same, PairClass::R2, auth),
            GateDecision::Test
        );
        let target = GateEvent::Failure(FailureInput::new(
            FailureStage::Target,
            FailureCause::Timeout,
            false,
            Verdict::NoVerdict,
        ));
        assert_eq!(
            gate(Relation::Same, PairClass::R2, target),
            GateDecision::Test
        );
    }

    #[test]
    fn r3_r4_auth_and_target_drop_transport_tests() {
        let auth = GateEvent::Failure(FailureInput::new(
            FailureStage::Protocol,
            FailureCause::Config,
            false,
            Verdict::CredentialRejected,
        ));
        assert_eq!(
            gate(Relation::Same, PairClass::R3, auth),
            GateDecision::Drop
        );
        let transport = GateEvent::Failure(FailureInput::new(
            FailureStage::Transport,
            FailureCause::Alert,
            true,
            Verdict::NoVerdict,
        ));
        assert_eq!(
            gate(Relation::Same, PairClass::R4, transport),
            GateDecision::Test
        );
        let target = GateEvent::Failure(FailureInput::new(
            FailureStage::Target,
            FailureCause::Timeout,
            false,
            Verdict::NoVerdict,
        ));
        assert_eq!(
            gate(Relation::Same, PairClass::R3, target),
            GateDecision::Drop
        );
    }

    #[test]
    fn local_refusal_tests_a_different_shape_only() {
        assert_eq!(
            gate(Relation::Same, PairClass::R2, GateEvent::LocalRefusal),
            GateDecision::Drop
        );
        assert_eq!(
            gate(Relation::Same, PairClass::R3, GateEvent::LocalRefusal),
            GateDecision::Test
        );
    }
}
