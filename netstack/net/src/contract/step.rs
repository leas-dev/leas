//! Caller-driven layer step contract.
//!
//! Layers receive borrowed input and caller-owned output/action/event slices;
//! they never own sockets, timers, tasks, channels, or an allocator.

use super::buf::{BufferView, Credits, OutputSpan};
use super::ctx::{ConnCtx, FlowCtx};
use super::event::{Disposition, StepError, StepFlags};
use super::time::{Deadline, Timestamp};
use crate::health::{HealthCounters, HealthSink};

/// Caller-provided action storage is full.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SinkFull;

/// Fixed-capacity caller-owned action sink.
pub struct ActionSink<'a, A> {
    items: &'a mut [A],
    len: usize,
}

impl<'a, A> ActionSink<'a, A> {
    /// Wrap a slice as an empty action sink.
    #[must_use]
    pub const fn new(items: &'a mut [A]) -> Self {
        Self { items, len: 0 }
    }

    /// Push one action, refusing overflow explicitly.
    pub fn push(&mut self, action: A) -> Result<(), SinkFull> {
        if self.len == self.items.len() {
            return Err(SinkFull);
        }
        self.items[self.len] = action;
        self.len += 1;
        Ok(())
    }

    /// Number of actions pushed.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether no action has been pushed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Remaining action capacity.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.items.len() - self.len
    }

    /// Whether the action sink is full.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len == self.items.len()
    }

    /// Pushed actions as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[A] {
        &self.items[..self.len]
    }

    /// Pushed actions mutably, for post-step inspection or draining.
    pub fn as_mut_slice(&mut self) -> &mut [A] {
        &mut self.items[..self.len]
    }
}

/// Borrowed input to one protocol step.
#[derive(Clone, Copy)]
pub struct StepInput<'a> {
    data: BufferView<'a>,
    credits: Credits,
    flags: StepFlags,
}

impl<'a> StepInput<'a> {
    /// Create step input from borrowed bytes, credits, and flags.
    #[must_use]
    pub const fn new(data: BufferView<'a>, credits: Credits, flags: StepFlags) -> Self {
        Self {
            data,
            credits,
            flags,
        }
    }

    /// Borrow input bytes.
    #[must_use]
    pub const fn data(&self) -> BufferView<'a> {
        self.data
    }

    /// Credit budget.
    #[must_use]
    pub const fn credits(&self) -> Credits {
        self.credits
    }

    /// Mutable credit budget for a layer that consumes credits.
    pub const fn credits_mut(&mut self) -> &mut Credits {
        &mut self.credits
    }

    /// Input flags.
    #[must_use]
    pub const fn flags(&self) -> StepFlags {
        self.flags
    }
}

/// Result of one protocol step.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StepResult<E> {
    /// Input bytes consumed.
    pub consumed: usize,
    /// Output bytes produced in the output span.
    pub produced: usize,
    /// Step disposition.
    pub disposition: Disposition,
    /// Deadline the layer wants the adapter to arm next, if any.
    pub next_deadline: Option<Deadline>,
    /// Optional layer-specific error.
    pub error: Option<E>,
}

impl<E> StepResult<E> {
    /// Construct a result with no error.
    #[must_use]
    pub const fn new(
        consumed: usize,
        produced: usize,
        disposition: Disposition,
        next_deadline: Option<Deadline>,
    ) -> Self {
        Self {
            consumed,
            produced,
            disposition,
            next_deadline,
            error: None,
        }
    }

    /// Attach a typed error.
    #[must_use]
    pub fn with_error(mut self, error: E) -> Self {
        self.error = Some(error);
        self
    }

    /// Convert the step error into a generic [`StepError`] class.
    #[must_use]
    pub const fn is_error(&self) -> bool {
        self.error.is_some()
    }
}

/// Parse-error helper for core layers that use the common error class.
#[must_use]
pub fn protocol_error(consumed: usize) -> StepResult<StepError> {
    StepResult::new(consumed, 0, Disposition::ProtocolError, None)
        .with_error(StepError::ProtocolViolation)
}

/// A sans-I/O protocol layer.
///
/// One call to [`Layer::step`] consumes borrowed input, writes into the
/// caller's output span, and appends actions and health events to caller
/// slices. Contexts are exclusively borrowed for the duration of the step.
pub trait Layer {
    /// Connection-level state type.
    type ConnState;
    /// Flow-level state type.
    type FlowState;
    /// Action type returned through [`ActionSink`].
    type Action;
    /// Layer-specific error type.
    type Error;

    /// Advance the layer by one deterministic step.
    fn step(
        &mut self,
        now: Timestamp,
        input: StepInput<'_>,
        conn: &mut ConnCtx<Self::ConnState>,
        flow: Option<&mut FlowCtx<Self::FlowState>>,
        out: OutputSpan<'_>,
        actions: &mut ActionSink<'_, Self::Action>,
        events: &mut HealthSink<'_>,
        counters: &mut HealthCounters,
    ) -> StepResult<Self::Error>;
}
