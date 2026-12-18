//! Typed Lab verdict outcomes.

use std::fmt;

/// Result of evaluating a deterministic Lab run.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Verdict {
    /// All expectations were met without runner errors.
    Pass,
    /// The run completed but did not meet an expectation.
    Fail,
    /// The run stopped before a decisive observation was possible.
    Inconclusive,
    /// The runner, trace, or layer reported a hard error.
    Error,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Inconclusive => "inconclusive",
            Self::Error => "error",
        })
    }
}

/// Structured reason attached to a verdict.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum VerdictReason {
    /// Expectations matched all observed values.
    ExpectationMet,
    /// Observed bytes, disposition, or events did not match expectations.
    ExpectationMismatch,
    /// A layer step reported an error.
    StepError,
    /// The bounded trace filled before the run ended.
    TraceOverflow,
    /// No step was executed before finishing.
    NoSteps,
    /// The configured step bound was exceeded.
    StepLimit,
    /// Replayed trace hash did not match the recorded hash.
    ReplayMismatch,
    /// A scenario or clock operation failed.
    InvalidRun,
}
