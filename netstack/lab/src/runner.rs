//! Deterministic runner that drives public core layers with virtual time.

use std::fmt;

use leas_net::contract::{
    ActionSink, BufferView, ConnCtx, Credits, Deadline, FlowCtx, Layer, OutputSpan, StepFlags,
    StepInput, Timestamp,
};
use leas_net::health::{HealthCounters, HealthEvent, HealthSink};

use crate::clock::{ClockError, FiredTimer, VirtualClock};
use crate::scenario::{Expectation, Scenario, ScenarioError};
use crate::trace::{MAX_TRACE_EVENTS, Trace, TraceEntry, TraceFull};
use crate::verdict::{Verdict, VerdictReason};

/// Error returned while driving or finishing a Lab run.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum RunError {
    /// Scenario validation failed.
    Scenario(ScenarioError),
    /// Clock operation failed.
    Clock(ClockError),
    /// A step timestamp moved backwards.
    BackwardsTime,
    /// Trace capacity filled while recording.
    TraceFull,
    /// The configured step limit was reached.
    StepLimit,
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scenario(error) => write!(f, "scenario error: {error}"),
            Self::Clock(error) => write!(f, "clock error: {error}"),
            Self::BackwardsTime => f.write_str("step timestamp moved backwards"),
            Self::TraceFull => f.write_str("trace storage is full"),
            Self::StepLimit => f.write_str("scenario step limit reached"),
        }
    }
}

impl std::error::Error for RunError {}

impl From<ClockError> for RunError {
    fn from(error: ClockError) -> Self {
        match error {
            ClockError::Backwards => Self::BackwardsTime,
            ClockError::Overflow => Self::Clock(error),
        }
    }
}

impl From<TraceFull> for RunError {
    fn from(_: TraceFull) -> Self {
        Self::TraceFull
    }
}

impl From<ScenarioError> for RunError {
    fn from(error: ScenarioError) -> Self {
        Self::Scenario(error)
    }
}

/// Summary of one driven step.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RunStep {
    /// Input bytes consumed.
    pub consumed: usize,
    /// Output bytes produced.
    pub produced: usize,
    /// Step disposition.
    pub disposition: leas_net::contract::Disposition,
    /// Deadline requested by the layer.
    pub next_deadline: Option<Deadline>,
    /// Whether the layer returned an error.
    pub had_error: bool,
    /// Number of actions pushed.
    pub actions: usize,
    /// Number of health events emitted.
    pub events: usize,
}

/// Final run evaluation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RunReport {
    /// Typed verdict.
    pub verdict: Verdict,
    /// Structured verdict reason.
    pub reason: VerdictReason,
    /// Number of steps driven.
    pub steps: u64,
    /// Final trace hash.
    pub trace_hash: u64,
}

/// Deterministic Lab runner over one scenario.
#[derive(Clone, Debug)]
pub struct Runner {
    scenario: Scenario,
    clock: VirtualClock,
    trace: Trace,
    steps: u64,
    armed_id: Option<u64>,
    armed_deadline: Option<Deadline>,
    timeout_pending: bool,
    seen_events: u32,
}

impl Runner {
    /// Construct a runner for a validated scenario.
    pub fn new(scenario: Scenario) -> Result<Self, ScenarioError> {
        scenario.validate()?;
        let capacity = usize::try_from(scenario.max_steps)
            .unwrap_or(usize::MAX)
            .min(crate::trace::MAX_TRACE_CAPACITY);
        let trace = Trace::new(scenario.seed, scenario.config_hash(), capacity);
        Ok(Self {
            scenario,
            clock: VirtualClock::new(Timestamp::ZERO),
            trace,
            steps: 0,
            armed_id: None,
            armed_deadline: None,
            timeout_pending: false,
            seen_events: 0,
        })
    }

    /// Scenario being driven.
    #[must_use]
    pub const fn scenario(&self) -> &Scenario {
        &self.scenario
    }

    /// Current virtual time.
    #[must_use]
    pub const fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// Trace accumulated so far.
    #[must_use]
    pub const fn trace(&self) -> &Trace {
        &self.trace
    }

    /// Steps driven so far.
    #[must_use]
    pub const fn steps(&self) -> u64 {
        self.steps
    }

    /// Advance virtual time without driving a layer.
    pub fn advance_to(&mut self, target: Timestamp) -> Result<Vec<FiredTimer>, RunError> {
        if target < self.now() {
            return Err(RunError::BackwardsTime);
        }
        let fired = self.clock.advance_to(target)?;
        if !fired.is_empty() {
            self.timeout_pending = true;
            if fired.iter().any(|timer| Some(timer.id) == self.armed_id) {
                self.armed_id = None;
                self.armed_deadline = None;
            }
        }
        Ok(fired)
    }

    fn sync_deadline(&mut self, next: Option<Deadline>) -> Result<(), RunError> {
        if next == self.armed_deadline {
            return Ok(());
        }
        if let Some(id) = self.armed_id.take() {
            self.clock.cancel(id);
        }
        self.armed_deadline = None;
        if let Some(deadline) = next {
            let id = self.clock.schedule(deadline, 0)?;
            self.armed_id = Some(id);
            self.armed_deadline = Some(deadline);
        }
        Ok(())
    }

    /// Drive one public layer step at `now`, firing due deadlines first.
    pub fn drive_step<L: Layer>(
        &mut self,
        now: Timestamp,
        layer: &mut L,
        conn: &mut ConnCtx<L::ConnState>,
        flow: Option<&mut FlowCtx<L::FlowState>>,
        data: BufferView<'_>,
        flags: StepFlags,
        credits: Credits,
        out: &mut [u8],
        actions: &mut [L::Action],
        events: &mut [HealthEvent],
        counters: &mut HealthCounters,
    ) -> Result<RunStep, RunError> {
        if self.steps >= u64::from(self.scenario.max_steps) {
            return Err(RunError::StepLimit);
        }
        if now < self.now() {
            return Err(RunError::BackwardsTime);
        }
        let fired = self.clock.advance_to(now)?;
        if !fired.is_empty() {
            self.timeout_pending = true;
            if fired.iter().any(|timer| Some(timer.id) == self.armed_id) {
                self.armed_id = None;
                self.armed_deadline = None;
            }
        }
        let mut step_flags = flags;
        if self.timeout_pending {
            step_flags = step_flags.with(StepFlags::TIMEOUT);
            self.timeout_pending = false;
        }
        let input = StepInput::new(data, credits, step_flags);
        let mut action_sink = ActionSink::new(actions);
        let mut event_sink = HealthSink::new(events);
        let result = layer.step(
            now,
            input,
            conn,
            flow,
            OutputSpan::new(out),
            &mut action_sink,
            &mut event_sink,
            counters,
        );
        let events_slice = event_sink.as_slice();
        for event in events_slice {
            if event.kind.code() < 32 {
                self.seen_events |= 1_u32 << event.kind.code();
            }
        }
        let mut stored_events = [None; MAX_TRACE_EVENTS];
        for (index, event) in events_slice.iter().take(MAX_TRACE_EVENTS).enumerate() {
            stored_events[index] = Some(*event);
        }
        let entry = TraceEntry {
            seq: self.steps,
            timestamp: now,
            input_len: u32::try_from(data.len()).unwrap_or(u32::MAX),
            consumed: u32::try_from(result.consumed).unwrap_or(u32::MAX),
            produced: u32::try_from(result.produced).unwrap_or(u32::MAX),
            disposition: result.disposition,
            next_deadline: result.next_deadline,
            actions: u16::try_from(action_sink.len()).unwrap_or(u16::MAX),
            error: result.error.is_some(),
            events_total: u16::try_from(events_slice.len()).unwrap_or(u16::MAX),
            events: stored_events,
        };
        self.trace.record(entry)?;
        self.sync_deadline(result.next_deadline)?;
        self.steps = self.steps.saturating_add(1);
        Ok(RunStep {
            consumed: result.consumed,
            produced: result.produced,
            disposition: result.disposition,
            next_deadline: result.next_deadline,
            had_error: result.error.is_some(),
            actions: action_sink.len(),
            events: events_slice.len(),
        })
    }

    /// Evaluate the scenario expectation, finalize the trace, and return a report.
    pub fn finish(&mut self) -> RunReport {
        let expectation = self.scenario.expectation;
        let total_produced = self.trace.entries().iter().fold(0_u64, |total, entry| {
            total.saturating_add(u64::from(entry.produced))
        });
        let produced = usize::try_from(total_produced).unwrap_or(usize::MAX);
        let last_disposition = self.trace.entries().last().map(|entry| entry.disposition);
        let had_error = self.trace.entries().iter().any(|entry| entry.error);
        let trace_overflow = self.trace.dropped() > 0;
        let required_event_seen = self.scenario.expectation.required_event.is_none_or(|kind| {
            kind.code() < 32 && (self.seen_events & (1_u32 << kind.code())) != 0
        });
        let (verdict, reason) = if trace_overflow {
            (Verdict::Error, VerdictReason::TraceOverflow)
        } else if had_error {
            (Verdict::Error, VerdictReason::StepError)
        } else if self.steps == 0 {
            (Verdict::Inconclusive, VerdictReason::NoSteps)
        } else {
            let bytes_ok =
                produced >= expectation.min_produced && produced <= expectation.max_produced;
            let disposition_ok = expectation
                .disposition
                .is_none_or(|wanted| Some(wanted) == last_disposition);
            let event_ok = required_event_seen;
            if bytes_ok && disposition_ok && event_ok {
                (Verdict::Pass, VerdictReason::ExpectationMet)
            } else {
                (Verdict::Fail, VerdictReason::ExpectationMismatch)
            }
        };
        let trace_hash = self.trace.finalize(verdict);
        RunReport {
            verdict,
            reason,
            steps: self.steps,
            trace_hash,
        }
    }
}

/// Evaluate an expectation directly (useful for tests and custom runners).
#[must_use]
pub fn expectation_matches(
    expectation: Expectation,
    produced: usize,
    disposition: Option<leas_net::contract::Disposition>,
    required_event_seen: bool,
) -> bool {
    produced >= expectation.min_produced
        && produced <= expectation.max_produced
        && expectation
            .disposition
            .is_none_or(|wanted| Some(wanted) == disposition)
        && expectation
            .required_event
            .is_none_or(|_| required_event_seen)
}
