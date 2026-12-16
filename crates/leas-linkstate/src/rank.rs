//! Link and endpoint ordering terms, unchanged from the legacy law.

use crate::projection::LinkView;
use crate::state::State;

/// The representative-LINK key tuple.
pub type RankKey = (u8, u8, u64, i64, i64);

/// The endpoint-major terms; identity (domain/sub-domain/address/id) is
/// appended by the DB's page key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointTerms {
    bin: u8,
    stab: u8,
    neg_weight: u64,
    alive: bool,
    proven: bool,
}

impl EndpointTerms {
    #[must_use]
    pub const fn new(bin: u8, stab: u8, neg_weight: u64, alive: bool, proven: bool) -> Self {
        Self {
            bin,
            stab,
            neg_weight,
            alive,
            proven,
        }
    }

    #[must_use]
    pub const fn bin(self) -> u8 {
        self.bin
    }

    #[must_use]
    pub const fn stab(self) -> u8 {
        self.stab
    }

    #[must_use]
    pub const fn neg_weight(self) -> u64 {
        self.neg_weight
    }

    #[must_use]
    pub const fn alive(self) -> bool {
        self.alive
    }

    #[must_use]
    pub const fn proven(self) -> bool {
        self.proven
    }
}

/// The representative-LINK key from components, so the DB materializer and
/// the in-memory projection cannot drift.
#[must_use]
pub const fn link_rank_key(bin: u8, stab: u8, weight: u64, seen: i64, protocol: i64) -> RankKey {
    (bin, stab, u64::MAX - weight, -seen, protocol)
}

/// Live-first minimum over `(index, live, key)` without allocating.
#[must_use]
pub fn representative<I>(links: I) -> Option<(usize, RankKey)>
where
    I: IntoIterator<Item = (usize, bool, RankKey)>,
{
    let mut live: Option<(usize, RankKey)> = None;
    let mut any: Option<(usize, RankKey)> = None;
    for (index, is_live, key) in links {
        if any.is_none_or(|(_, best)| key < best) {
            any = Some((index, key));
        }
        if is_live && live.is_none_or(|(_, best)| key < best) {
            live = Some((index, key));
        }
    }
    live.or(any)
}

/// The live-first predicate: unpurged and the newest ring sample succeeded.
/// It selects the representative.
fn live(view: &LinkView<'_>) -> bool {
    !view.purged() && view.link().ring().latest_ok() == Some(true)
}

/// The `State::Alive` predicate: live and no failure marker. A
/// positive-evidence failure never samples the ring, so the ring keeps
/// reporting the earlier success while the row is failing.
fn alive(view: &LinkView<'_>) -> bool {
    live(view) && view.link().failure().is_none()
}

/// The representative link over borrowed views.
#[must_use]
pub fn representative_index(links: &[LinkView<'_>]) -> Option<(usize, RankKey)> {
    representative(
        links
            .iter()
            .enumerate()
            .map(|(index, view)| (index, live(view), view.rank_key())),
    )
}

/// `rank_alive`: any link that is [`alive`].
#[must_use]
pub fn rank_alive(links: &[LinkView<'_>]) -> bool {
    links.iter().any(alive)
}

/// `rank_proven`: any unpurged link in `Alive` or `Degraded`.
#[must_use]
pub fn rank_proven(links: &[LinkView<'_>]) -> bool {
    links
        .iter()
        .any(|view| !view.purged() && matches!(view.state(), State::Alive | State::Degraded))
}

/// Compute the endpoint terms from its links. `None` when there are no links.
#[must_use]
pub fn endpoint_terms(links: &[LinkView<'_>]) -> Option<EndpointTerms> {
    let (representative, (bin, stab, neg_weight, _, _)) = representative_index(links)?;
    let alive = links.get(representative).is_some_and(alive);
    let proven = rank_proven(links);
    Some(EndpointTerms::new(bin, stab, neg_weight, alive, proven))
}

/// The three-valued page band. `bin == 16` or a stale claim is band 2.
#[must_use]
pub const fn band(newest_claim: i64, cutoff: i64, bin: u8, alive: bool) -> u8 {
    if newest_claim < cutoff || bin == 16 {
        2
    } else if alive {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::{band, endpoint_terms, rank_alive, rank_proven, representative_index};
    use crate::facts::{
        EndpointFacts, FailureFact, FailureKind, LinkFacts, LinkKey, Measurement, MeasurementKind,
        ProtocolFacts, Ring, Testability,
    };
    use crate::projection::LinkView;

    const PROTO: ProtocolFacts = ProtocolFacts::new(1, Testability::testable(), 0);
    const ENDPOINT: EndpointFacts = EndpointFacts::new(2, false);

    fn view<'a>(protocol: &'a ProtocolFacts, link: &'a LinkFacts) -> LinkView<'a> {
        LinkView::new(protocol, &ENDPOINT, link)
    }

    fn facts(delay: i32, seen: i64, ring: Ring) -> LinkFacts {
        LinkFacts::new(
            LinkKey::new(1, 2),
            ring,
            Some(Measurement::new(MeasurementKind::Real, delay)),
            None,
            false,
            seen,
            false,
        )
    }

    #[test]
    fn representative_prefers_live_then_key() {
        let slow = facts(900, 10, Ring::new(0b1, 1).expect("valid"));
        let fast = facts(40, 5, Ring::EMPTY);
        let links = [view(&PROTO, &slow), view(&PROTO, &fast)];
        let (index, _) = representative_index(&links).expect("links");
        assert_eq!(index, 0, "live link outranks a faster untested one");
        assert!(rank_alive(&links));
        assert!(rank_proven(&links));
    }

    #[test]
    fn endpoint_terms_use_the_representative_and_any_proven_link() {
        let slow = facts(900, 10, Ring::new(0b1, 1).expect("valid"));
        let fast = facts(40, 5, Ring::EMPTY);
        let links = [view(&PROTO, &slow), view(&PROTO, &fast)];
        let terms = endpoint_terms(&links).expect("links");
        assert_eq!(terms.bin(), 4);
        assert!(terms.alive());
        assert!(terms.proven());
    }

    /// A positive-evidence failure never samples the ring, so the ring can
    /// still report an earlier success while the row is failing. The band's
    /// alive term must match `State::Alive`: the marker term is required.
    #[test]
    fn an_errored_link_is_not_alive_even_with_a_success_ring() {
        let errored = LinkFacts::new(
            LinkKey::new(1, 2),
            Ring::new(0b1, 1).expect("valid"),
            Some(Measurement::new(MeasurementKind::Real, 40)),
            Some(FailureFact::new(FailureKind::Real, None)),
            false,
            10,
            false,
        );
        let clean = facts(900, 5, Ring::new(0b1, 1).expect("valid"));
        // The representative is still the ring-live errored link (its key is
        // better), so the ENDPOINT is not alive through it...
        let terms = endpoint_terms(&[view(&PROTO, &errored), view(&PROTO, &clean)]).expect("links");
        assert_eq!(terms.bin(), 0, "the errored link still represents");
        assert!(!terms.alive(), "a failure marker is not Alive");
        // ...while a genuinely clean link alone keeps the endpoint alive.
        assert!(
            endpoint_terms(&[view(&PROTO, &clean)])
                .expect("links")
                .alive()
        );
    }

    #[test]
    fn band_is_stale_or_purged_then_alive() {
        assert_eq!(band(100, 50, 0, false), 1);
        assert_eq!(band(100, 50, 0, true), 0);
        assert_eq!(band(100, 50, 12, false), 1);
        assert_eq!(band(40, 50, 0, true), 2);
        assert_eq!(band(100, 50, 16, true), 2);
    }
}
