//! Seven evidence states and the legacy ordering evidence class.

use crate::event::TransitionError;
use crate::scope::StateMask;

/// The link lifecycle state. The discriminants are persisted in `link_state`
/// and are append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum State {
    Alive = 0,
    Degraded = 1,
    TransportOnly = 2,
    Unverified = 3,
    Failed = 4,
    Unresolved = 5,
    Untestable = 6,
}

impl State {
    /// Every state, in discriminant order.
    pub const ALL: [Self; 7] = [
        Self::Alive,
        Self::Degraded,
        Self::TransportOnly,
        Self::Unverified,
        Self::Failed,
        Self::Unresolved,
        Self::Untestable,
    ];

    /// The persisted discriminant.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Alive => 0,
            Self::Degraded => 1,
            Self::TransportOnly => 2,
            Self::Unverified => 3,
            Self::Failed => 4,
            Self::Unresolved => 5,
            Self::Untestable => 6,
        }
    }

    /// Read a persisted discriminant; an unknown value fails closed.
    pub const fn from_u8(value: u8) -> Result<Self, TransitionError> {
        match value {
            0 => Ok(Self::Alive),
            1 => Ok(Self::Degraded),
            2 => Ok(Self::TransportOnly),
            3 => Ok(Self::Unverified),
            4 => Ok(Self::Failed),
            5 => Ok(Self::Unresolved),
            6 => Ok(Self::Untestable),
            other => Err(TransitionError::UnknownState(other)),
        }
    }

    /// The compact UI token.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Alive => "Alive",
            Self::Degraded => "Degraded",
            Self::TransportOnly => "Transport",
            Self::Unverified => "New",
            Self::Failed => "Failed",
            Self::Unresolved => "Unresolved",
            Self::Untestable => "Untestable",
        }
    }

    /// This state as its page-filter bit.
    #[must_use]
    pub const fn mask(self) -> StateMask {
        match self {
            Self::Alive => StateMask::ALIVE,
            Self::Degraded => StateMask::DEGRADED,
            Self::TransportOnly => StateMask::TRANSPORT_ONLY,
            Self::Unverified => StateMask::UNVERIFIED,
            Self::Failed => StateMask::FAILED,
            Self::Unresolved => StateMask::UNRESOLVED,
            Self::Untestable => StateMask::UNTESTABLE,
        }
    }
}

/// The legacy ordering bin (`0..=16`). The state machine explains this key; it
/// does not replace it, so the page order and the parity golden stay exact.
///
/// `Purged` (16) is the sink: a purged link sorts below every live band.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvidenceClass(u8);

impl EvidenceClass {
    /// Real/fast/untested/error/DNS bins are 0..=15; 16 is purged.
    pub const MAX: u8 = 16;
    /// The purge sink.
    pub const PURGED: Self = Self(Self::MAX);

    /// Validate a legacy bin read from storage.
    pub const fn from_bin(bin: u8) -> Result<Self, TransitionError> {
        if bin <= Self::MAX {
            Ok(Self(bin))
        } else {
            Err(TransitionError::UnknownEvidenceClass(bin))
        }
    }

    /// The legacy bin value.
    #[must_use]
    pub const fn bin(self) -> u8 {
        self.0
    }

    /// Whether this is the purge sink.
    #[must_use]
    pub const fn is_purged(self) -> bool {
        self.0 == Self::MAX
    }
}

#[cfg(test)]
mod tests {
    use super::{EvidenceClass, State};
    use crate::event::TransitionError;

    #[test]
    fn state_discriminants_are_stable_and_round_trip() {
        for (raw, state) in State::ALL.into_iter().enumerate() {
            let raw = u8::try_from(raw).expect("seven states fit u8");
            assert_eq!(state.as_u8(), raw);
            assert_eq!(State::from_u8(raw), Ok(state));
        }
    }

    #[test]
    fn unknown_state_fails_closed() {
        assert_eq!(State::from_u8(7), Err(TransitionError::UnknownState(7)));
        assert_eq!(State::from_u8(255), Err(TransitionError::UnknownState(255)));
    }

    #[test]
    fn evidence_class_bounds_and_purge_sink() {
        assert!(EvidenceClass::from_bin(0).is_ok());
        assert!(EvidenceClass::from_bin(16).is_ok());
        assert_eq!(
            EvidenceClass::from_bin(17),
            Err(TransitionError::UnknownEvidenceClass(17))
        );
        assert!(EvidenceClass::PURGED.is_purged());
        assert!(!EvidenceClass::from_bin(15).expect("valid").is_purged());
    }
}
