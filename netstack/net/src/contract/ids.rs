//! Opaque identifiers and generations used by the sans-I/O contract.

use core::fmt;

macro_rules! id_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u64);

        impl $name {
            /// Create a nonzero identifier.
            #[must_use]
            pub const fn new(raw: u64) -> Option<Self> {
                if raw == 0 { None } else { Some(Self(raw)) }
            }

            /// Return the raw nonzero value.
            #[must_use]
            pub const fn get(self) -> u64 {
                self.0
            }

            /// Return the next identifier, or `None` at the numeric limit.
            #[must_use]
            pub const fn checked_next(self) -> Option<Self> {
                match self.0.checked_add(1) {
                    Some(next) => Self::new(next),
                    None => None,
                }
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.0)
            }
        }
    };
}

id_type!(
    /// Connection identifier within an adapter or Lab driver.
    ConnId
);
id_type!(
    /// Flow identifier within a connection.
    FlowId
);
id_type!(
    /// Stream identifier within a multiplexed connection.
    StreamId
);

/// Maximum number of distinct protocol layers tracked by health counters.
pub const MAX_LAYERS: u16 = 32;

/// Layer identifier, one-based and bounded by [`MAX_LAYERS`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LayerId(u16);

impl LayerId {
    /// Create a layer identifier in `1..=MAX_LAYERS`.
    #[must_use]
    pub const fn new(raw: u16) -> Option<Self> {
        if raw >= 1 && raw <= MAX_LAYERS {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Return the one-based layer number.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// Return the zero-based counter index.
    #[must_use]
    pub const fn index(self) -> usize {
        (self.0 - 1) as usize
    }

    /// Return the next layer identifier, or `None` at `MAX_LAYERS`.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        Self::new(self.0.saturating_add(1))
    }
}

impl fmt::Debug for LayerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LayerId({})", self.0)
    }
}

/// Monotonic context generation; zero is never a valid generation.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(u32);

impl Generation {
    /// Initial generation for a newly constructed context.
    pub const INITIAL: Self = Self(1);

    /// Create a nonzero generation.
    #[must_use]
    pub const fn new(raw: u32) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// Return the raw generation value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Advance to the next generation, or `None` at `u32::MAX`.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Self::new(next),
            None => None,
        }
    }
}

impl fmt::Debug for Generation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Generation({})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{ConnId, Generation, LayerId, MAX_LAYERS};

    #[test]
    fn ids_refuse_zero_and_increment_at_limits() {
        assert!(ConnId::new(0).is_none());
        let id = ConnId::new(41).expect("nonzero id");
        assert_eq!(id.get(), 41);
        assert_eq!(id.checked_next().map(ConnId::get), Some(42));
        let max = ConnId::new(u64::MAX).expect("max id");
        assert!(max.checked_next().is_none());

        assert!(LayerId::new(0).is_none());
        assert_eq!(LayerId::new(1).map(LayerId::index), Some(0));
        assert_eq!(LayerId::new(MAX_LAYERS).map(LayerId::get), Some(MAX_LAYERS));
        assert!(LayerId::new(MAX_LAYERS + 1).is_none());
        assert!(
            LayerId::new(MAX_LAYERS)
                .expect("last layer")
                .checked_next()
                .is_none()
        );

        assert!(Generation::new(0).is_none());
        assert_eq!(
            Generation::INITIAL.checked_next().map(Generation::get),
            Some(2)
        );
        assert!(
            Generation::new(u32::MAX)
                .expect("max gen")
                .checked_next()
                .is_none()
        );
    }
}
