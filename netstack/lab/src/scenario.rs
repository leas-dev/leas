//! In-memory Lab scenario configuration and stable config hashing.

use std::fmt;

use leas_net::contract::Disposition;
use leas_net::health::HealthKind;

use crate::path::PathConfig;

/// Current in-memory scenario format version.
pub const FORMAT_VERSION: u32 = 1;

/// Scenario validation error.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ScenarioError {
    /// Format version does not match this Lab build.
    UnsupportedFormat(u32),
    /// `max_steps` must be nonzero.
    ZeroStepLimit,
}

impl fmt::Display for ScenarioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedFormat(version) => {
                write!(f, "unsupported scenario format version {version}")
            }
            Self::ZeroStepLimit => f.write_str("scenario max_steps must be nonzero"),
        }
    }
}

impl std::error::Error for ScenarioError {}

/// Expected outcome of a Lab run.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Expectation {
    /// Minimum total produced bytes across steps.
    pub min_produced: usize,
    /// Maximum total produced bytes across steps.
    pub max_produced: usize,
    /// Required final step disposition, if any.
    pub disposition: Option<Disposition>,
    /// Required health event kind somewhere in the trace, if any.
    pub required_event: Option<HealthKind>,
}

impl Default for Expectation {
    fn default() -> Self {
        Self {
            min_produced: 0,
            max_produced: usize::MAX,
            disposition: None,
            required_event: None,
        }
    }
}

/// Typed in-memory scenario; file serialization is deferred.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scenario {
    /// Scenario format version.
    pub format_version: u32,
    /// Deterministic seed.
    pub seed: u64,
    /// Emulated paths; index is the path slot.
    pub paths: Vec<PathConfig>,
    /// Stall threshold used by health aggregation.
    pub stall_after_ns: u64,
    /// Maximum steps allowed before a run is an error.
    pub max_steps: u32,
    /// Expected outcome.
    pub expectation: Expectation,
}

impl Scenario {
    /// Construct a valid default scenario with one default path.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            seed,
            paths: vec![PathConfig::default()],
            stall_after_ns: 1_000_000_000,
            max_steps: 1024,
            expectation: Expectation::default(),
        }
    }

    /// Validate scenario invariants.
    pub const fn validate(&self) -> Result<(), ScenarioError> {
        if self.format_version != FORMAT_VERSION {
            return Err(ScenarioError::UnsupportedFormat(self.format_version));
        }
        if self.max_steps == 0 {
            return Err(ScenarioError::ZeroStepLimit);
        }
        Ok(())
    }

    /// Deterministic FNV-1a hash of scenario configuration and expectation.
    #[must_use]
    pub fn config_hash(&self) -> u64 {
        let mut hash = Fnv1a::new();
        hash.u32(self.format_version);
        hash.u64(self.seed);
        hash.u64(self.stall_after_ns);
        hash.u32(self.max_steps);
        hash.u64(self.paths.len() as u64);
        for path in &self.paths {
            hash.u64(path.delay_ns);
            hash.u64(path.jitter_ns);
            hash.u32(path.loss_up_ppm);
            hash.u32(path.loss_down_ppm);
            hash.u32(path.duplicate_ppm);
            hash.u32(path.reorder_ppm);
            hash.u64(path.reorder_extra_ns);
            hash.u64(path.duplicate_delay_ns);
            hash.u32(path.max_qps);
            hash.u64(path.max_payload as u64);
            match path.truncate_to {
                Some(limit) => {
                    hash.u8(1);
                    hash.u64(limit as u64);
                }
                None => hash.u8(0),
            }
        }
        hash.u64(self.expectation.min_produced as u64);
        hash.u64(self.expectation.max_produced as u64);
        hash.u8(self.expectation.disposition.map_or(0, disposition_code));
        hash.u16(
            self.expectation
                .required_event
                .map_or(0, leas_net::health::HealthKind::code),
        );
        hash.finish()
    }
}

const fn disposition_code(disposition: Disposition) -> u8 {
    match disposition {
        Disposition::Progress => 1,
        Disposition::Partial => 2,
        Disposition::WouldBlock => 3,
        Disposition::EndOfStream => 4,
        Disposition::Closed => 5,
        Disposition::Reset => 6,
        Disposition::ProtocolError => 7,
        Disposition::LocalLimit => 8,
    }
}

/// Small deterministic FNV-1a helper shared by scenario and trace hashing.
#[derive(Clone, Copy, Debug)]
pub struct Fnv1a {
    state: u64,
}

impl Fnv1a {
    /// Offset basis.
    pub const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    /// Prime.
    pub const PRIME: u64 = 0x0000_0100_0000_01b3;

    /// Start a new hash.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: Self::OFFSET,
        }
    }

    /// Mix raw bytes.
    pub fn bytes(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.state ^= u64::from(*byte);
            self.state = self.state.wrapping_mul(Self::PRIME);
        }
    }

    /// Mix one byte.
    pub fn u8(&mut self, value: u8) {
        self.state ^= u64::from(value);
        self.state = self.state.wrapping_mul(Self::PRIME);
    }

    /// Mix a 16-bit little-endian value.
    pub fn u16(&mut self, value: u16) {
        self.bytes(&value.to_le_bytes());
    }

    /// Mix a 32-bit little-endian value.
    pub fn u32(&mut self, value: u32) {
        self.bytes(&value.to_le_bytes());
    }

    /// Mix a 64-bit little-endian value.
    pub fn u64(&mut self, value: u64) {
        self.bytes(&value.to_le_bytes());
    }

    /// Finish and return the hash.
    #[must_use]
    pub const fn finish(self) -> u64 {
        self.state
    }
}

impl Default for Fnv1a {
    fn default() -> Self {
        Self::new()
    }
}
