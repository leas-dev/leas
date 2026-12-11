//! Link domains, the page state masks, and the one global batch target.

use bitflags::bitflags;

use crate::state::State;

bitflags! {
    /// The seven lifecycle states as filter bits.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct StateMask: u8 {
        const ALIVE = 1 << 0;
        const DEGRADED = 1 << 1;
        const TRANSPORT_ONLY = 1 << 2;
        const UNVERIFIED = 1 << 3;
        const FAILED = 1 << 4;
        const UNRESOLVED = 1 << 5;
        const UNTESTABLE = 1 << 6;

        /// Every state.
        const ALL = Self::ALIVE.bits()
            | Self::DEGRADED.bits()
            | Self::TRANSPORT_ONLY.bits()
            | Self::UNVERIFIED.bits()
            | Self::FAILED.bits()
            | Self::UNRESOLVED.bits()
            | Self::UNTESTABLE.bits();

        /// The Active view's default: evidence a user can still test.
        const NEW = Self::ALIVE.bits() | Self::DEGRADED.bits() | Self::UNVERIFIED.bits();
    }
}

impl Default for StateMask {
    fn default() -> Self {
        Self::ALL
    }
}

/// A link's domain, and the three-state selector built on it.
///
/// Domain membership is per link: `Purgatory` is a purged link or one whose
/// own `last_seen_at` is older than the active TTL. It is not an endpoint
/// property; a mixed endpoint can hold links in both domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkDomain {
    Active,
    Purgatory,
    All,
}

impl LinkDomain {
    /// Classify one link. `All` is a selector value, never a stored domain.
    #[must_use]
    pub const fn classify(purged: bool, last_seen_at: i64, cutoff: i64) -> Self {
        if purged || last_seen_at < cutoff {
            Self::Purgatory
        } else {
            Self::Active
        }
    }

    /// Stored encoding: `0` Active, `1` Purgatory. `All` is a selector only.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::Purgatory => 1,
            Self::All => 2,
        }
    }

    /// The factory state mask for this page.
    #[must_use]
    pub const fn page_default_states(self) -> StateMask {
        match self {
            Self::Active => StateMask::NEW,
            Self::Purgatory | Self::All => StateMask::ALL,
        }
    }
}

/// The global batch target: one domain selector plus one state mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BatchTarget {
    domain: LinkDomain,
    states: StateMask,
}

impl BatchTarget {
    /// The factory target: Active domain, every state.
    pub const DEFAULT: Self = Self {
        domain: LinkDomain::Active,
        states: StateMask::ALL,
    };

    /// A saved/read target. Empty state selection is invalid.
    #[must_use]
    pub const fn new(domain: LinkDomain, states: StateMask) -> Option<Self> {
        if states.is_empty() {
            None
        } else {
            Some(Self { domain, states })
        }
    }

    /// The domain selector.
    #[must_use]
    pub const fn domain(self) -> LinkDomain {
        self.domain
    }

    /// The state selector.
    #[must_use]
    pub const fn states(self) -> StateMask {
        self.states
    }

    /// Whether a link belongs to this target.
    #[must_use]
    pub const fn matches(self, state: State, domain: LinkDomain) -> bool {
        self.states.contains(state.mask()) && self.domain.includes(domain)
    }
}

impl LinkDomain {
    /// Whether this selector includes the link's stored domain.
    #[must_use]
    pub const fn includes(self, domain: Self) -> bool {
        matches!(self, Self::All)
            || matches!(
                (self, domain),
                (Self::Active, Self::Active) | (Self::Purgatory, Self::Purgatory)
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{BatchTarget, LinkDomain, StateMask};
    use crate::state::State;

    #[test]
    fn state_mask_and_state_enum_stay_in_lockstep() {
        let union = State::ALL
            .into_iter()
            .fold(StateMask::empty(), |mask, state| mask | state.mask());
        assert_eq!(union, StateMask::ALL);
    }

    #[test]
    fn active_defaults_are_new_not_all() {
        assert_eq!(LinkDomain::Active.page_default_states(), StateMask::NEW);
        assert!(StateMask::NEW.contains(State::Unverified.mask()));
        assert!(!StateMask::NEW.contains(State::Failed.mask()));
        assert_eq!(LinkDomain::Purgatory.page_default_states(), StateMask::ALL);
        assert_eq!(LinkDomain::All.page_default_states(), StateMask::ALL);
    }

    #[test]
    fn link_domain_classifies_per_link() {
        let cutoff = 100;
        assert_eq!(LinkDomain::classify(true, 0, cutoff), LinkDomain::Purgatory);
        assert_eq!(
            LinkDomain::classify(false, 99, cutoff),
            LinkDomain::Purgatory
        );
        assert_eq!(LinkDomain::classify(false, 100, cutoff), LinkDomain::Active);
        assert_eq!(
            LinkDomain::classify(true, 100, cutoff),
            LinkDomain::Purgatory
        );
        assert!(LinkDomain::All.includes(LinkDomain::Active));
        assert!(LinkDomain::All.includes(LinkDomain::Purgatory));
        assert!(!LinkDomain::Active.includes(LinkDomain::Purgatory));
        assert!(!LinkDomain::Purgatory.includes(LinkDomain::Active));
    }

    #[test]
    fn batch_target_has_one_domain_and_one_state_axis() {
        let target = BatchTarget::new(LinkDomain::Purgatory, StateMask::FAILED).expect("valid");
        assert!(target.matches(State::Failed, LinkDomain::Purgatory));
        assert!(!target.matches(State::Failed, LinkDomain::Active));
        assert!(!target.matches(State::Alive, LinkDomain::Purgatory));
        assert_eq!(
            BatchTarget::new(LinkDomain::Active, StateMask::empty()),
            None
        );
        assert_eq!(BatchTarget::DEFAULT.domain(), LinkDomain::Active);
        assert_eq!(BatchTarget::DEFAULT.states(), StateMask::ALL);
        assert!(BatchTarget::DEFAULT.matches(State::Failed, LinkDomain::Active));
        assert!(!BatchTarget::DEFAULT.matches(State::Failed, LinkDomain::Purgatory));
    }
}
