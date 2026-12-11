//! Borrowed projections over the three fact aggregates.

use crate::facts::{EndpointFacts, LinkFacts, ProtocolFacts};
use crate::rank::RankKey;
use crate::state::{EvidenceClass, State};

/// One link seen through its protocol, endpoint and link facts.
#[derive(Debug, Clone, Copy)]
pub struct LinkView<'a> {
    protocol: &'a ProtocolFacts,
    endpoint: &'a EndpointFacts,
    link: &'a LinkFacts,
}

impl<'a> LinkView<'a> {
    #[must_use]
    pub const fn new(
        protocol: &'a ProtocolFacts,
        endpoint: &'a EndpointFacts,
        link: &'a LinkFacts,
    ) -> Self {
        Self {
            protocol,
            endpoint,
            link,
        }
    }

    #[must_use]
    pub const fn protocol(self) -> &'a ProtocolFacts {
        self.protocol
    }

    #[must_use]
    pub const fn endpoint(self) -> &'a EndpointFacts {
        self.endpoint
    }

    #[must_use]
    pub const fn link(self) -> &'a LinkFacts {
        self.link
    }

    /// The total state predicate (spec D7, first match wins).
    #[must_use]
    pub fn state(self) -> State {
        if self.protocol.testability().is_unsupported() || self.link.untestable() {
            return State::Untestable;
        }
        if self.endpoint.dns_unresolved() && self.link.measurement().is_none() {
            return State::Unresolved;
        }
        let ring = self.link.ring();
        if ring.proven() {
            return if ring.latest_ok() == Some(true) && self.link.failure().is_none() {
                State::Alive
            } else {
                State::Degraded
            };
        }
        if self.link.failure().is_some() {
            return State::Failed;
        }
        if self.link.measurement().is_some() {
            return State::TransportOnly;
        }
        State::Unverified
    }

    /// Purge is orthogonal to the state.
    #[must_use]
    pub const fn purged(self) -> bool {
        self.link.purged()
    }

    /// The legacy ordering bin. The state explains it; it does not replace it.
    #[must_use]
    pub fn evidence_class(self) -> EvidenceClass {
        let measurement = self.link.measurement();
        let bin = evidence_class_bin(
            self.purged(),
            self.endpoint.dns_unresolved(),
            measurement.map(crate::facts::Measurement::kind),
            measurement.map_or(0, crate::facts::Measurement::delay_ms),
            self.link.failure().map(crate::facts::FailureFact::kind),
            self.link.ring().proven(),
        );
        EvidenceClass::from_bin(bin).expect("evidence-class law returns 0..=16")
    }

    /// The representative-LINK key, exactly the legacy tuple.
    #[must_use]
    pub fn rank_key(self) -> RankKey {
        (
            self.evidence_class().bin(),
            self.link.ring().stab_bin(),
            u64::MAX - self.protocol.weight(),
            -self.link.seen_secs(),
            self.protocol.key(),
        )
    }
}

/// `0..=5` for a delay: `<50 <100 <250 <500 <1000 >=1000`.
#[must_use]
pub const fn delay_bin(delay: i32) -> u8 {
    if delay < 50 {
        0
    } else if delay < 100 {
        1
    } else if delay < 250 {
        2
    } else if delay < 500 {
        3
    } else if delay < 1000 {
        4
    } else {
        5
    }
}

/// The legacy evidence class from raw facts, shared by the projection and the
/// DB's row materializer. `0..=16`; `16` is the purge sink.
#[must_use]
pub const fn evidence_class_bin(
    purged: bool,
    dns_unresolved: bool,
    measurement: Option<crate::facts::MeasurementKind>,
    delay_ms: i32,
    failure: Option<crate::facts::FailureKind>,
    proven: bool,
) -> u8 {
    use crate::facts::{FailureKind, MeasurementKind};
    if purged {
        return 16;
    }
    if dns_unresolved && measurement.is_none() {
        return 15;
    }
    if let Some(kind) = failure {
        if matches!(kind, FailureKind::Real | FailureKind::Name) {
            if !proven {
                return 13;
            }
            return match measurement {
                Some(MeasurementKind::Real) => delay_bin(delay_ms),
                Some(MeasurementKind::Fast) => 6 + delay_bin(delay_ms),
                None => 13,
            };
        }
        return 14;
    }
    match measurement {
        Some(MeasurementKind::Real) => delay_bin(delay_ms),
        Some(MeasurementKind::Fast) => 6 + delay_bin(delay_ms),
        None => 12,
    }
}

#[cfg(test)]
mod tests {
    use super::{LinkView, delay_bin};
    use crate::facts::{
        EndpointFacts, FailureCause, FailureFact, FailureKind, FailurePair, FailureStage,
        LinkFacts, LinkKey, Measurement, MeasurementKind, ProtocolFacts, Ring, Testability,
    };
    use crate::state::State;

    const PROTO: ProtocolFacts = ProtocolFacts::new(7, Testability::testable(), 0);
    const ENDPOINT: EndpointFacts = EndpointFacts::new(9, false);

    fn link(
        measurement: Option<Measurement>,
        failure: Option<FailureFact>,
        ring: Ring,
    ) -> LinkFacts {
        LinkFacts::new(
            LinkKey::new(7, 9),
            ring,
            measurement,
            failure,
            false,
            0,
            false,
        )
    }

    fn failure(kind: FailureKind) -> FailureFact {
        FailureFact::new(
            kind,
            Some(FailurePair::new(FailureStage::Dial, FailureCause::Timeout)),
        )
    }

    #[test]
    fn delay_bins_match_the_legacy_boundaries() {
        let cases = [
            (0, 0),
            (49, 0),
            (50, 1),
            (99, 1),
            (100, 2),
            (249, 2),
            (250, 3),
            (499, 3),
            (500, 4),
            (999, 4),
            (1000, 5),
            (i32::MAX, 5),
        ];
        for (delay, want) in cases {
            assert_eq!(delay_bin(delay), want, "delay {delay}");
        }
    }

    fn state_of(
        measurement: Option<Measurement>,
        failure: Option<FailureFact>,
        ring: Ring,
    ) -> State {
        LinkView::new(&PROTO, &ENDPOINT, &link(measurement, failure, ring)).state()
    }

    #[test]
    fn state_predicate_is_total_and_ordered() {
        assert_eq!(state_of(None, None, Ring::EMPTY), State::Unverified);
        assert_eq!(
            state_of(
                Some(Measurement::new(MeasurementKind::Fast, 40)),
                None,
                Ring::EMPTY
            ),
            State::TransportOnly
        );
        assert_eq!(
            state_of(None, Some(failure(FailureKind::Real)), Ring::EMPTY),
            State::Failed
        );
        assert_eq!(
            state_of(
                Some(Measurement::new(MeasurementKind::Fast, 40)),
                Some(failure(FailureKind::Fast)),
                Ring::new(0b1, 1).expect("valid")
            ),
            State::Degraded
        );
        assert_eq!(
            state_of(
                Some(Measurement::new(MeasurementKind::Real, 40)),
                None,
                Ring::new(0b1, 1).expect("valid")
            ),
            State::Alive
        );
    }

    #[test]
    fn unresolved_requires_no_measurement() {
        let unresolved = EndpointFacts::new(9, true);
        let measured = link(
            Some(Measurement::new(MeasurementKind::Real, 40)),
            None,
            Ring::new(0b1, 1).expect("valid"),
        );
        assert_eq!(
            LinkView::new(&PROTO, &unresolved, &measured).state(),
            State::Alive
        );
        let unmeasured = link(None, None, Ring::EMPTY);
        assert_eq!(
            LinkView::new(&PROTO, &unresolved, &unmeasured).state(),
            State::Unresolved
        );
    }

    #[test]
    fn untestable_outranks_every_other_fact() {
        let unsupported = ProtocolFacts::new(
            7,
            Testability::unsupported(crate::facts::ReasonCode::new(1)),
            0,
        );
        let proven = link(
            Some(Measurement::new(MeasurementKind::Real, 40)),
            None,
            Ring::new(0b1, 1).expect("valid"),
        );
        assert_eq!(
            LinkView::new(&unsupported, &ENDPOINT, &proven).state(),
            State::Untestable
        );
    }

    #[test]
    fn evidence_class_keeps_the_legacy_bins() {
        let measured = link(
            Some(Measurement::new(MeasurementKind::Real, 40)),
            None,
            Ring::new(0b1, 1).expect("valid"),
        );
        assert_eq!(
            LinkView::new(&PROTO, &ENDPOINT, &measured)
                .evidence_class()
                .bin(),
            0
        );
        let failed = link(None, Some(failure(FailureKind::Real)), Ring::EMPTY);
        assert_eq!(
            LinkView::new(&PROTO, &ENDPOINT, &failed)
                .evidence_class()
                .bin(),
            13
        );
        let fast_failed = link(None, Some(failure(FailureKind::Fast)), Ring::EMPTY);
        assert_eq!(
            LinkView::new(&PROTO, &ENDPOINT, &fast_failed)
                .evidence_class()
                .bin(),
            14
        );
    }
}
