//! Immutable facts the law reads. No storage, runtime or protocol types.

use core::net::IpAddr;

use crate::event::TransitionError;

/// The link identity: one protocol config on one endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkKey {
    protocol: i64,
    endpoint: i64,
}

impl LinkKey {
    #[must_use]
    pub const fn new(protocol: i64, endpoint: i64) -> Self {
        Self { protocol, endpoint }
    }

    #[must_use]
    pub const fn protocol(self) -> i64 {
        self.protocol
    }

    #[must_use]
    pub const fn endpoint(self) -> i64 {
        self.endpoint
    }
}

/// Opaque source identity; the core never inspects it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceKey(pub i64);

/// TCP or UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum L4Family {
    Tcp,
    Udp,
}

impl L4Family {
    pub const fn from_u8(value: u8) -> Result<Self, TransitionError> {
        match value {
            0 => Ok(Self::Tcp),
            1 => Ok(Self::Udp),
            other => Err(TransitionError::UnknownL4(other)),
        }
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Tcp => 0,
            Self::Udp => 1,
        }
    }
}

/// A pinned probe destination. Equality is the gate's `Same` test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DialTarget {
    address: IpAddr,
    port: u16,
    l4: L4Family,
}

impl DialTarget {
    pub const fn new(address: IpAddr, port: u16, l4: L4Family) -> Result<Self, TransitionError> {
        if port == 0 {
            return Err(TransitionError::InvalidDialTarget);
        }
        Ok(Self { address, port, l4 })
    }

    #[must_use]
    pub const fn address(self) -> IpAddr {
        self.address
    }

    #[must_use]
    pub const fn port(self) -> u16 {
        self.port
    }

    #[must_use]
    pub const fn l4(self) -> L4Family {
        self.l4
    }
}

/// Real versus transport-only measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MeasurementKind {
    Real,
    Fast,
}

impl MeasurementKind {
    pub const fn from_u8(value: u8) -> Result<Self, TransitionError> {
        match value {
            0 => Ok(Self::Real),
            1 => Ok(Self::Fast),
            other => Err(TransitionError::UnknownMeasurement(other)),
        }
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Real => 0,
            Self::Fast => 1,
        }
    }
}

/// The newest latency measurement on a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Measurement {
    kind: MeasurementKind,
    delay_ms: i32,
}

impl Measurement {
    #[must_use]
    pub const fn new(kind: MeasurementKind, delay_ms: i32) -> Self {
        Self { kind, delay_ms }
    }

    #[must_use]
    pub const fn kind(self) -> MeasurementKind {
        self.kind
    }

    #[must_use]
    pub const fn delay_ms(self) -> i32 {
        self.delay_ms
    }
}

/// The stored error bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureKind {
    Real,
    Fast,
    Name,
}

impl FailureKind {
    pub const fn from_u8(value: u8) -> Result<Self, TransitionError> {
        match value {
            0 => Ok(Self::Real),
            1 => Ok(Self::Fast),
            2 => Ok(Self::Name),
            other => Err(TransitionError::UnknownFailureKind(other)),
        }
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Real => 0,
            Self::Fast => 1,
            Self::Name => 2,
        }
    }
}

/// Which stage of the probe died.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureStage {
    Dial,
    Transport,
    Protocol,
    Target,
}

impl FailureStage {
    pub const fn from_u8(value: u8) -> Result<Self, TransitionError> {
        match value {
            0 => Ok(Self::Dial),
            1 => Ok(Self::Transport),
            2 => Ok(Self::Protocol),
            3 => Ok(Self::Target),
            other => Err(TransitionError::UnknownFailureStage(other)),
        }
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Dial => 0,
            Self::Transport => 1,
            Self::Protocol => 2,
            Self::Target => 3,
        }
    }
}

/// The nature of a probe failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureCause {
    Timeout,
    Refused,
    NoRoute,
    Nxdomain,
    Alert,
    Status,
    Framing,
    Config,
    Io,
}

impl FailureCause {
    pub const fn from_u8(value: u8) -> Result<Self, TransitionError> {
        match value {
            0 => Ok(Self::Timeout),
            1 => Ok(Self::Refused),
            2 => Ok(Self::NoRoute),
            3 => Ok(Self::Nxdomain),
            4 => Ok(Self::Alert),
            5 => Ok(Self::Status),
            6 => Ok(Self::Framing),
            7 => Ok(Self::Config),
            8 => Ok(Self::Io),
            other => Err(TransitionError::UnknownFailureCause(other)),
        }
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Timeout => 0,
            Self::Refused => 1,
            Self::NoRoute => 2,
            Self::Nxdomain => 3,
            Self::Alert => 4,
            Self::Status => 5,
            Self::Framing => 6,
            Self::Config => 7,
            Self::Io => 8,
        }
    }
}

/// A stage and cause that are always present together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FailurePair {
    stage: FailureStage,
    cause: FailureCause,
}

impl FailurePair {
    #[must_use]
    pub const fn new(stage: FailureStage, cause: FailureCause) -> Self {
        Self { stage, cause }
    }

    #[must_use]
    pub const fn stage(self) -> FailureStage {
        self.stage
    }

    #[must_use]
    pub const fn cause(self) -> FailureCause {
        self.cause
    }
}

/// The persisted error marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FailureFact {
    kind: FailureKind,
    pair: Option<FailurePair>,
}

impl FailureFact {
    #[must_use]
    pub const fn new(kind: FailureKind, pair: Option<FailurePair>) -> Self {
        Self { kind, pair }
    }

    #[must_use]
    pub const fn kind(self) -> FailureKind {
        self.kind
    }

    #[must_use]
    pub const fn pair(self) -> Option<FailurePair> {
        self.pair
    }
}

/// Auth-ish protocol verdict, independent of the numeric status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    NoVerdict,
    CredentialRejected,
    Accepted,
}

impl Verdict {
    pub const fn from_u8(value: u8) -> Result<Self, TransitionError> {
        match value {
            0 => Ok(Self::NoVerdict),
            1 => Ok(Self::CredentialRejected),
            2 => Ok(Self::Accepted),
            other => Err(TransitionError::UnknownVerdict(other)),
        }
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::NoVerdict => 0,
            Self::CredentialRejected => 1,
            Self::Accepted => 2,
        }
    }

    #[must_use]
    pub const fn credential_rejected(self) -> bool {
        matches!(self, Self::CredentialRejected)
    }
}

/// Stable, append-only refusal reason id. The DB assigns the ids; the core
/// only carries them and never parses reason text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReasonCode(u16);

impl ReasonCode {
    #[must_use]
    pub const fn new(code: u16) -> Self {
        Self(code)
    }

    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Native capability verdict for a protocol row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TestabilityKind {
    Testable,
    Unsupported,
    Unknown,
}

impl TestabilityKind {
    pub const fn from_u8(value: u8) -> Result<Self, TransitionError> {
        match value {
            0 => Ok(Self::Testable),
            1 => Ok(Self::Unsupported),
            2 => Ok(Self::Unknown),
            other => Err(TransitionError::UnknownTestability(other)),
        }
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Testable => 0,
            Self::Unsupported => 1,
            Self::Unknown => 2,
        }
    }
}

/// A capability verdict plus its append-only reason code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Testability {
    kind: TestabilityKind,
    reason: Option<ReasonCode>,
}

impl Testability {
    #[must_use]
    pub const fn unknown() -> Self {
        Self {
            kind: TestabilityKind::Unknown,
            reason: None,
        }
    }

    #[must_use]
    pub const fn testable() -> Self {
        Self {
            kind: TestabilityKind::Testable,
            reason: None,
        }
    }

    #[must_use]
    pub const fn unsupported(reason: ReasonCode) -> Self {
        Self {
            kind: TestabilityKind::Unsupported,
            reason: Some(reason),
        }
    }

    pub fn from_parts(kind: u8, reason: Option<u16>) -> Result<Self, TransitionError> {
        let kind = TestabilityKind::from_u8(kind)?;
        if matches!(kind, TestabilityKind::Testable) && reason.is_some() {
            return Err(TransitionError::InvalidTestability);
        }
        Ok(Self {
            kind,
            reason: reason.map(ReasonCode::new),
        })
    }

    #[must_use]
    pub const fn kind(self) -> TestabilityKind {
        self.kind
    }

    #[must_use]
    pub const fn reason(self) -> Option<ReasonCode> {
        self.reason
    }

    #[must_use]
    pub const fn is_unsupported(self) -> bool {
        matches!(self.kind, TestabilityKind::Unsupported)
    }
}

/// Samples in the stability window.
pub const STAB_WINDOW: u8 = 16;
/// Samples required before the ratio is trusted.
pub const STAB_WARMUP: u8 = 4;
/// The neutral stability bin.
pub const STAB_NEUTRAL: u8 = 4;

/// A bounded ring of real-probe outcomes; bit `i` is the `i`-th oldest sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ring {
    mask: u64,
    len: u8,
}

impl Ring {
    pub const EMPTY: Self = Self { mask: 0, len: 0 };

    /// Clamp a stored ring: an oversized `len` truncates to the window and
    /// bits above `len` are dropped, so a corrupt row cannot shift out of
    /// bounds.
    #[must_use]
    pub const fn from_raw(mask: u64, len: u8) -> Self {
        let len = if len > STAB_WINDOW { STAB_WINDOW } else { len };
        let live = if len == 0 { 0 } else { (1u64 << len) - 1 };
        Self {
            mask: mask & live,
            len,
        }
    }

    pub const fn new(mask: u64, len: u8) -> Result<Self, TransitionError> {
        if len > STAB_WINDOW || (mask >> len) != 0 {
            return Err(TransitionError::InvalidRing);
        }
        Ok(Self { mask, len })
    }

    #[must_use]
    pub const fn mask(self) -> u64 {
        self.mask
    }

    #[must_use]
    pub const fn len(self) -> u8 {
        self.len
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn append(self, ok: bool) -> Self {
        let bit = if ok { 1u64 } else { 0u64 };
        if self.len < STAB_WINDOW {
            Self {
                mask: self.mask | (bit << self.len),
                len: self.len + 1,
            }
        } else {
            Self {
                mask: (self.mask >> 1) | (bit << (STAB_WINDOW - 1)),
                len: self.len,
            }
        }
    }

    #[must_use]
    pub const fn successes(self) -> u32 {
        self.mask.count_ones()
    }

    #[must_use]
    pub const fn proven(self) -> bool {
        self.successes() > 0
    }

    #[must_use]
    pub const fn latest_ok(self) -> Option<bool> {
        if self.len == 0 {
            None
        } else {
            Some((self.mask >> (self.len - 1)) & 1 == 1)
        }
    }

    #[must_use]
    pub const fn stab_bin(self) -> u8 {
        if self.len < STAB_WARMUP {
            return STAB_NEUTRAL;
        }
        let rate = (self.successes() * 100) / self.len as u32;
        if rate >= 95 {
            0
        } else if rate >= 85 {
            1
        } else if rate >= 75 {
            2
        } else if rate >= 60 {
            3
        } else if rate >= 45 {
            4
        } else if rate >= 30 {
            5
        } else if rate >= 15 {
            6
        } else {
            7
        }
    }

    #[must_use]
    pub const fn streak(self) -> u8 {
        let mut streak = 0;
        let mut i = self.len;
        while i > 0 {
            i -= 1;
            if (self.mask >> i) & 1 == 1 {
                streak += 1;
            } else {
                break;
            }
        }
        streak
    }
}

/// Facts of one protocol config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolFacts {
    key: i64,
    testability: Testability,
    weight: u64,
}

impl ProtocolFacts {
    #[must_use]
    pub const fn new(key: i64, testability: Testability, weight: u64) -> Self {
        Self {
            key,
            testability,
            weight,
        }
    }

    #[must_use]
    pub const fn key(self) -> i64 {
        self.key
    }

    #[must_use]
    pub const fn testability(self) -> Testability {
        self.testability
    }

    #[must_use]
    pub const fn weight(self) -> u64 {
        self.weight
    }
}

/// Facts of one endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointFacts {
    key: i64,
    dns_unresolved: bool,
}

impl EndpointFacts {
    #[must_use]
    pub const fn new(key: i64, dns_unresolved: bool) -> Self {
        Self {
            key,
            dns_unresolved,
        }
    }

    #[must_use]
    pub const fn key(self) -> i64 {
        self.key
    }

    #[must_use]
    pub const fn dns_unresolved(self) -> bool {
        self.dns_unresolved
    }
}

/// Facts of one link. The ring is the real-probe evidence; the measurement is
/// the newest latency sample; `purged` is the orthogonal verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkFacts {
    pub(crate) key: LinkKey,
    pub(crate) ring: Ring,
    pub(crate) measurement: Option<Measurement>,
    pub(crate) failure: Option<FailureFact>,
    pub(crate) purged: bool,
    pub(crate) seen_secs: i64,
    pub(crate) untestable: bool,
}

impl LinkFacts {
    #[must_use]
    pub const fn new(
        key: LinkKey,
        ring: Ring,
        measurement: Option<Measurement>,
        failure: Option<FailureFact>,
        purged: bool,
        seen_secs: i64,
        untestable: bool,
    ) -> Self {
        Self {
            key,
            ring,
            measurement,
            failure,
            purged,
            seen_secs,
            untestable,
        }
    }

    #[must_use]
    pub const fn key(self) -> LinkKey {
        self.key
    }

    #[must_use]
    pub const fn ring(self) -> Ring {
        self.ring
    }

    #[must_use]
    pub const fn measurement(self) -> Option<Measurement> {
        self.measurement
    }

    #[must_use]
    pub const fn failure(self) -> Option<FailureFact> {
        self.failure
    }

    #[must_use]
    pub const fn purged(self) -> bool {
        self.purged
    }

    #[must_use]
    pub const fn seen_secs(self) -> i64 {
        self.seen_secs
    }

    #[must_use]
    pub const fn untestable(self) -> bool {
        self.untestable
    }
}

#[cfg(test)]
mod tests {
    use core::net::Ipv4Addr;

    use super::{
        DialTarget, FailureCause, FailureStage, L4Family, Measurement, MeasurementKind, Ring,
        STAB_NEUTRAL, STAB_WINDOW, Testability, TestabilityKind, Verdict,
    };

    #[test]
    fn ring_boundaries_are_validated() {
        assert_eq!(Ring::new(0, 0), Ok(Ring::EMPTY));
        assert!(Ring::new(0, STAB_WINDOW).is_ok());
        assert!(Ring::new(0, STAB_WINDOW + 1).is_err());
        assert!(Ring::new(1 << STAB_WINDOW, STAB_WINDOW).is_err());
        assert!(Ring::new(1 << 5, 5).is_err());
    }

    #[test]
    fn ring_append_keeps_len_and_top_bit() {
        let mut ring = Ring::EMPTY;
        for _ in 0..STAB_WINDOW {
            ring = ring.append(true);
        }
        assert_eq!(ring.len(), STAB_WINDOW);
        assert_eq!(ring.latest_ok(), Some(true));
        assert_eq!(ring.successes(), u32::from(STAB_WINDOW));
        ring = ring.append(false);
        assert_eq!(ring.len(), STAB_WINDOW);
        assert_eq!(ring.latest_ok(), Some(false));
    }

    #[test]
    fn ring_warmup_is_neutral() {
        assert_eq!(Ring::EMPTY.stab_bin(), STAB_NEUTRAL);
        let ring = Ring::new(0b1, 1).expect("valid");
        assert_eq!(ring.stab_bin(), STAB_NEUTRAL);
        assert_eq!(ring.latest_ok(), Some(true));
        assert_eq!(ring.streak(), 1);
    }

    #[test]
    fn dial_target_rejects_zero_port() {
        let address = Ipv4Addr::LOCALHOST.into();
        assert!(DialTarget::new(address, 0, L4Family::Tcp).is_err());
        let target = DialTarget::new(address, 443, L4Family::Tcp).expect("valid");
        assert_eq!(target.port(), 443);
        assert_eq!(target.l4(), L4Family::Tcp);
    }

    #[test]
    fn unknown_persisted_discriminants_fail_closed() {
        assert!(Verdict::from_u8(3).is_err());
        assert!(TestabilityKind::from_u8(3).is_err());
        assert!(MeasurementKind::from_u8(2).is_err());
        assert!(FailureStage::from_u8(4).is_err());
        assert!(FailureCause::from_u8(9).is_err());
        assert!(L4Family::from_u8(2).is_err());
    }

    #[test]
    fn testability_unknown_is_not_unsupported() {
        assert_eq!(Testability::unknown().kind(), TestabilityKind::Unknown);
        assert!(!Testability::unknown().is_unsupported());
        assert!(Testability::unsupported(super::ReasonCode::new(1)).is_unsupported());
        assert!(Testability::from_parts(0, Some(1)).is_err());
    }

    #[test]
    fn evidence_measurement_round_trips() {
        let measurement = Measurement::new(MeasurementKind::Real, 42);
        assert_eq!(measurement.delay_ms(), 42);
        assert_eq!(measurement.kind(), MeasurementKind::Real);
    }
}
