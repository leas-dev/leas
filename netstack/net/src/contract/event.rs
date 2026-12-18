//! Typed dispositions, errors, flags, actions, and sealed capability markers.

use core::fmt;
use core::marker::PhantomData;

use super::ids::LayerId;

/// Result category of one protocol step.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Disposition {
    /// Input was consumed and/or output produced.
    Progress,
    /// Some output was produced but input remains.
    Partial,
    /// The operation cannot proceed until the caller supplies capacity or data.
    WouldBlock,
    /// The stream or flow reached a clean end.
    EndOfStream,
    /// The connection or flow was closed locally or by the peer.
    Closed,
    /// The peer or transport reset the connection.
    Reset,
    /// The peer violated the protocol.
    ProtocolError,
    /// A local capacity, deadline, or policy limit stopped the step.
    LocalLimit,
}

impl fmt::Display for Disposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Progress => "progress",
            Self::Partial => "partial",
            Self::WouldBlock => "would-block",
            Self::EndOfStream => "end-of-stream",
            Self::Closed => "closed",
            Self::Reset => "reset",
            Self::ProtocolError => "protocol-error",
            Self::LocalLimit => "local-limit",
        })
    }
}

/// Typed step error classes; layers may define richer domain errors.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum StepError {
    /// The output buffer or credit budget was too small.
    BufferTooSmall,
    /// The input did not match the expected protocol shape.
    InvalidInput,
    /// Capacity or credits are currently unavailable.
    WouldBlock,
    /// The context or connection is closed.
    Closed,
    /// The requested capability is not supported by this layer.
    UnsupportedCapability,
    /// A configured bound was exceeded.
    LimitExceeded,
    /// The peer violated the protocol.
    ProtocolViolation,
    /// A deadline expired.
    DeadlineExceeded,
}

/// Step input flags.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct StepFlags(u8);

impl StepFlags {
    /// Input bytes are available.
    pub const READABLE: u8 = 1 << 0;
    /// Output buffer space is available.
    pub const WRITABLE: u8 = 1 << 1;
    /// End-of-stream was observed on the input side.
    pub const END_OF_STREAM: u8 = 1 << 2;
    /// The transport observed a reset.
    pub const RESET: u8 = 1 << 3;
    /// A deadline or timeout fired.
    pub const TIMEOUT: u8 = 1 << 4;
    /// The input is a datagram boundary.
    pub const DATAGRAM: u8 = 1 << 5;

    /// Empty flags.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Flags with the given bits set.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Return the raw bit set.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether all bits in `mask` are set.
    #[must_use]
    pub const fn contains(self, mask: u8) -> bool {
        self.0 & mask == mask
    }

    /// Return a copy with `mask` bits set.
    #[must_use]
    pub const fn with(self, mask: u8) -> Self {
        Self(self.0 | mask)
    }
}

/// Generic typed action for layers that do not need bespoke actions.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Action {
    /// Emit `len` bytes already present in the output span.
    Write {
        /// Producing layer.
        layer: LayerId,
        /// Byte count.
        len: u32,
    },
    /// Flush buffered output.
    Flush {
        /// Producing layer.
        layer: LayerId,
    },
    /// Close the connection or flow.
    Close {
        /// Producing layer.
        layer: LayerId,
    },
    /// Reset the connection or flow.
    Reset {
        /// Producing layer.
        layer: LayerId,
    },
    /// Arm a deadline.
    SetDeadline {
        /// Producing layer.
        layer: LayerId,
        /// Deadline in nanoseconds from the step origin.
        at_ns: u64,
    },
    /// Cancel the current deadline.
    ClearDeadline {
        /// Producing layer.
        layer: LayerId,
    },
    /// Drop the current input or flow.
    Drop {
        /// Producing layer.
        layer: LayerId,
    },
    /// Retry the same operation after capacity becomes available.
    Retry {
        /// Producing layer.
        layer: LayerId,
    },
}

/// Sealed static capability markers.
pub mod capability {
    use super::PhantomData;
    use core::fmt;

    mod sealed {
        pub trait Sealed {}
    }

    /// Transport shape marker.
    pub trait Kind: sealed::Sealed {
        /// Human-readable marker name.
        const NAME: &'static str;
    }

    /// Byte-stream capability marker.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Stream;

    /// Datagram capability marker.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Datagram;

    impl sealed::Sealed for Stream {}
    impl sealed::Sealed for Datagram {}
    impl Kind for Stream {
        const NAME: &'static str = "stream";
    }
    impl Kind for Datagram {
        const NAME: &'static str = "datagram";
    }

    /// A statically selected capability marker.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Capable<K: Kind> {
        marker: PhantomData<K>,
    }

    impl<K: Kind> Capable<K> {
        /// Construct the marker.
        #[must_use]
        pub const fn new() -> Self {
            Self {
                marker: PhantomData,
            }
        }

        /// Capability name.
        #[must_use]
        pub const fn name(&self) -> &'static str {
            K::NAME
        }
    }

    impl<K: Kind> Default for Capable<K> {
        fn default() -> Self {
            Self::new()
        }
    }

    /// Sealed trait implemented only for stream capability kinds.
    pub trait StreamOnly: Kind + sealed::Sealed {
        /// Whether this capability denotes a byte stream.
        const IS_STREAM: bool;
    }

    impl StreamOnly for Stream {
        const IS_STREAM: bool = true;
    }

    impl<K: Kind> sealed::Sealed for Capable<K> {}

    /// Require a stream capability at compile time.
    ///
    /// ```compile_fail
    /// use leas_net::contract::event::capability::{Capable, Datagram, require_stream};
    ///
    /// let _ = require_stream(&Capable::<Datagram>::new());
    /// ```
    #[must_use]
    pub const fn require_stream<K: StreamOnly>(_capability: &Capable<K>) -> bool {
        K::IS_STREAM
    }

    impl fmt::Display for Capable<Stream> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("stream")
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{Capable, Datagram, Kind, Stream, require_stream};

        #[test]
        fn stream_capability_is_static_and_typed() {
            assert_eq!(Capable::<Stream>::new().name(), "stream");
            assert_eq!(Capable::<Datagram>::new().name(), "datagram");
            assert!(require_stream(&Capable::<Stream>::new()));
            assert_eq!(Stream::NAME, "stream");
            assert_eq!(Datagram::NAME, "datagram");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Disposition, StepError, StepFlags};
    use crate::contract::step::StepResult;

    #[test]
    fn step_flags_combine_and_step_result_tracks_error() {
        let flags = StepFlags::empty()
            .with(StepFlags::READABLE)
            .with(StepFlags::END_OF_STREAM);
        assert!(flags.contains(StepFlags::READABLE));
        assert!(flags.contains(StepFlags::READABLE | StepFlags::END_OF_STREAM));
        assert!(!flags.contains(StepFlags::RESET));
        assert_eq!(flags.bits(), StepFlags::READABLE | StepFlags::END_OF_STREAM);

        let result = StepResult::<StepError>::new(2, 3, Disposition::Progress, None);
        assert!(!result.is_error());
        let result = result.with_error(StepError::InvalidInput);
        assert!(result.is_error());
        assert_eq!(result.error, Some(StepError::InvalidInput));
    }
}
