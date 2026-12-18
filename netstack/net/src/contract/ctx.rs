//! Pooled connection and flow contexts with generation guards.
//!
//! Contexts are owned by the adapter, passed as exclusive `&mut` values to a
//! step, and never shared across threads or wrapped in locks.

use core::fmt;

use super::ids::{ConnId, FlowId, Generation};
use super::time::{Deadline, Timestamp};

/// Error returned by context lifecycle operations.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum CtxError {
    /// A step is currently active on this context.
    Active,
    /// The context is draining an in-flight operation.
    Draining,
    /// The generation counter is exhausted.
    GenerationOverflow,
    /// A stale token did not match the context generation.
    StaleGeneration,
    /// A token belongs to a different identifier.
    WrongContext,
}

impl fmt::Debug for CtxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Active => "Active",
            Self::Draining => "Draining",
            Self::GenerationOverflow => "GenerationOverflow",
            Self::StaleGeneration => "StaleGeneration",
            Self::WrongContext => "WrongContext",
        })
    }
}

/// Token identifying one generation of a connection context.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ConnToken {
    /// Connection identifier.
    pub conn_id: ConnId,
    /// Generation at token creation.
    pub generation: Generation,
}

/// Token identifying one generation of a flow context.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FlowToken {
    /// Connection identifier the flow belongs to.
    pub conn_id: ConnId,
    /// Flow identifier.
    pub flow_id: FlowId,
    /// Generation at token creation.
    pub generation: Generation,
}

/// Connection-level state carried across steps.
#[derive(Debug)]
pub struct ConnCtx<S> {
    conn_id: ConnId,
    generation: Generation,
    state: S,
    deadline: Option<Deadline>,
    last_step: Option<Timestamp>,
    last_progress: Timestamp,
    health_seq: u64,
    active: bool,
    draining: bool,
}

impl<S> ConnCtx<S> {
    /// Create a connection context at [`Generation::INITIAL`].
    #[must_use]
    pub const fn new(conn_id: ConnId, state: S) -> Self {
        Self {
            conn_id,
            generation: Generation::INITIAL,
            state,
            deadline: None,
            last_step: None,
            last_progress: Timestamp::ZERO,
            health_seq: 0,
            active: false,
            draining: false,
        }
    }

    /// Connection identifier.
    #[must_use]
    pub const fn conn_id(&self) -> ConnId {
        self.conn_id
    }

    /// Current generation.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Current generation token.
    #[must_use]
    pub const fn token(&self) -> ConnToken {
        ConnToken {
            conn_id: self.conn_id,
            generation: self.generation,
        }
    }

    /// Check a token against this context.
    pub const fn validate(&self, token: ConnToken) -> Result<(), CtxError> {
        if token.conn_id.get() != self.conn_id.get() {
            return Err(CtxError::WrongContext);
        }
        if token.generation.get() != self.generation.get() {
            return Err(CtxError::StaleGeneration);
        }
        Ok(())
    }

    /// Borrow connection state.
    #[must_use]
    pub const fn state(&self) -> &S {
        &self.state
    }

    /// Mutably borrow connection state.
    #[must_use]
    pub const fn state_mut(&mut self) -> &mut S {
        &mut self.state
    }

    /// Configured deadline, if any.
    #[must_use]
    pub const fn deadline(&self) -> Option<Deadline> {
        self.deadline
    }

    /// Set or clear the connection deadline.
    pub const fn set_deadline(&mut self, deadline: Option<Deadline>) {
        self.deadline = deadline;
    }

    /// Last step timestamp.
    #[must_use]
    pub const fn last_step(&self) -> Option<Timestamp> {
        self.last_step
    }

    /// Timestamp of the last recorded progress.
    #[must_use]
    pub const fn last_progress(&self) -> Timestamp {
        self.last_progress
    }

    /// Mark observable progress at `now`.
    pub const fn note_progress(&mut self, now: Timestamp) {
        self.last_progress = now;
    }

    /// Whether a step is currently active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Whether the context is draining.
    #[must_use]
    pub const fn is_draining(&self) -> bool {
        self.draining
    }

    /// Record a step at `now`.
    pub const fn mark_step(&mut self, now: Timestamp) {
        self.last_step = Some(now);
    }

    /// Return the next health event sequence number.
    #[must_use]
    pub const fn next_event_seq(&mut self) -> u64 {
        let seq = self.health_seq;
        self.health_seq = self.health_seq.saturating_add(1);
        seq
    }

    /// Enter a step; fails if a step is already active or draining.
    pub const fn begin_step(&mut self) -> Result<(), CtxError> {
        if self.active {
            return Err(CtxError::Active);
        }
        if self.draining {
            return Err(CtxError::Draining);
        }
        self.active = true;
        Ok(())
    }

    /// Leave a step.
    pub const fn end_step(&mut self) {
        self.active = false;
    }

    /// Mark the context as draining; reset is refused until draining ends.
    pub const fn begin_drain(&mut self) -> Result<(), CtxError> {
        if self.active {
            return Err(CtxError::Active);
        }
        if self.draining {
            return Err(CtxError::Draining);
        }
        self.draining = true;
        Ok(())
    }

    /// Finish draining.
    pub const fn end_drain(&mut self) {
        self.draining = false;
    }

    /// Reset an idle context for reuse with a new identifier, advancing generation.
    pub fn reset(&mut self, conn_id: ConnId, state: S) -> Result<Generation, CtxError> {
        if self.active {
            return Err(CtxError::Active);
        }
        if self.draining {
            return Err(CtxError::Draining);
        }
        let next = self
            .generation
            .checked_next()
            .ok_or(CtxError::GenerationOverflow)?;
        self.conn_id = conn_id;
        self.generation = next;
        self.state = state;
        self.deadline = None;
        self.last_step = None;
        self.last_progress = Timestamp::ZERO;
        self.health_seq = 0;
        Ok(next)
    }
}

/// Flow-level state carried across steps.
#[derive(Debug)]
pub struct FlowCtx<F> {
    conn_id: ConnId,
    flow_id: FlowId,
    generation: Generation,
    state: F,
    deadline: Option<Deadline>,
    started_at: Timestamp,
    last_step: Option<Timestamp>,
    health_seq: u64,
    active: bool,
    draining: bool,
}

impl<F> FlowCtx<F> {
    /// Create a flow context at [`Generation::INITIAL`].
    #[must_use]
    pub const fn new(conn_id: ConnId, flow_id: FlowId, started_at: Timestamp, state: F) -> Self {
        Self {
            conn_id,
            flow_id,
            generation: Generation::INITIAL,
            state,
            deadline: None,
            started_at,
            last_step: None,
            health_seq: 0,
            active: false,
            draining: false,
        }
    }

    /// Connection identifier.
    #[must_use]
    pub const fn conn_id(&self) -> ConnId {
        self.conn_id
    }

    /// Flow identifier.
    #[must_use]
    pub const fn flow_id(&self) -> FlowId {
        self.flow_id
    }

    /// Current generation.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Current generation token.
    #[must_use]
    pub const fn token(&self) -> FlowToken {
        FlowToken {
            conn_id: self.conn_id,
            flow_id: self.flow_id,
            generation: self.generation,
        }
    }

    /// Check a token against this context.
    pub const fn validate(&self, token: FlowToken) -> Result<(), CtxError> {
        if token.conn_id.get() != self.conn_id.get() || token.flow_id.get() != self.flow_id.get() {
            return Err(CtxError::WrongContext);
        }
        if token.generation.get() != self.generation.get() {
            return Err(CtxError::StaleGeneration);
        }
        Ok(())
    }

    /// Borrow flow state.
    #[must_use]
    pub const fn state(&self) -> &F {
        &self.state
    }

    /// Mutably borrow flow state.
    #[must_use]
    pub const fn state_mut(&mut self) -> &mut F {
        &mut self.state
    }

    /// Configured deadline, if any.
    #[must_use]
    pub const fn deadline(&self) -> Option<Deadline> {
        self.deadline
    }

    /// Set or clear the flow deadline.
    pub const fn set_deadline(&mut self, deadline: Option<Deadline>) {
        self.deadline = deadline;
    }

    /// Creation timestamp.
    #[must_use]
    pub const fn started_at(&self) -> Timestamp {
        self.started_at
    }

    /// Last step timestamp.
    #[must_use]
    pub const fn last_step(&self) -> Option<Timestamp> {
        self.last_step
    }

    /// Record a step at `now`.
    pub const fn mark_step(&mut self, now: Timestamp) {
        self.last_step = Some(now);
    }

    /// Return the next health event sequence number.
    #[must_use]
    pub const fn next_event_seq(&mut self) -> u64 {
        let seq = self.health_seq;
        self.health_seq = self.health_seq.saturating_add(1);
        seq
    }

    /// Whether a step is currently active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Whether the context is draining.
    #[must_use]
    pub const fn is_draining(&self) -> bool {
        self.draining
    }

    /// Enter a step; fails if a step is already active or draining.
    pub const fn begin_step(&mut self) -> Result<(), CtxError> {
        if self.active {
            return Err(CtxError::Active);
        }
        if self.draining {
            return Err(CtxError::Draining);
        }
        self.active = true;
        Ok(())
    }

    /// Leave a step.
    pub const fn end_step(&mut self) {
        self.active = false;
    }

    /// Mark the context as draining.
    pub const fn begin_drain(&mut self) -> Result<(), CtxError> {
        if self.active {
            return Err(CtxError::Active);
        }
        if self.draining {
            return Err(CtxError::Draining);
        }
        self.draining = true;
        Ok(())
    }

    /// Finish draining.
    pub const fn end_drain(&mut self) {
        self.draining = false;
    }

    /// Reset an idle flow context for reuse, advancing generation.
    pub fn reset(
        &mut self,
        conn_id: ConnId,
        flow_id: FlowId,
        started_at: Timestamp,
        state: F,
    ) -> Result<Generation, CtxError> {
        if self.active {
            return Err(CtxError::Active);
        }
        if self.draining {
            return Err(CtxError::Draining);
        }
        let next = self
            .generation
            .checked_next()
            .ok_or(CtxError::GenerationOverflow)?;
        self.conn_id = conn_id;
        self.flow_id = flow_id;
        self.generation = next;
        self.state = state;
        self.deadline = None;
        self.started_at = started_at;
        self.last_step = None;
        self.health_seq = 0;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::{ConnCtx, CtxError, FlowCtx, FlowToken};
    use crate::contract::{ConnId, Deadline, FlowId, Generation, Timestamp};

    #[test]
    fn conn_context_generation_and_lifecycle_are_guarded() {
        let conn_id = ConnId::new(1).expect("conn");
        let next_id = ConnId::new(2).expect("conn");
        let mut ctx = ConnCtx::new(conn_id, 10_u32);
        assert_eq!(ctx.generation(), Generation::INITIAL);
        let stale = ctx.token();
        assert_eq!(ctx.validate(stale), Ok(()));
        ctx.set_deadline(Deadline::after(Timestamp::ZERO, 5));
        ctx.note_progress(Timestamp::new(3));
        assert_eq!(ctx.next_event_seq(), 0);
        assert_eq!(ctx.next_event_seq(), 1);

        ctx.begin_step().expect("idle");
        assert_eq!(ctx.begin_step(), Err(CtxError::Active));
        assert_eq!(ctx.reset(next_id, 20), Err(CtxError::Active));
        ctx.end_step();

        ctx.begin_drain().expect("idle");
        assert_eq!(ctx.reset(next_id, 20), Err(CtxError::Draining));
        ctx.end_drain();

        let generation = ctx.reset(next_id, 20).expect("reset");
        assert_eq!(generation.get(), 2);
        assert_eq!(*ctx.state(), 20);
        assert_eq!(ctx.deadline(), None);
        assert_eq!(ctx.last_progress(), Timestamp::ZERO);
        assert_eq!(ctx.next_event_seq(), 0);
        assert_eq!(ctx.validate(stale), Err(CtxError::WrongContext));
        let current = ctx.token();
        assert_eq!(current.generation, generation);
        assert_eq!(ctx.validate(current), Ok(()));
    }

    #[test]
    fn flow_context_reset_rejects_stale_generation() {
        let conn_id = ConnId::new(3).expect("conn");
        let flow_id = FlowId::new(4).expect("flow");
        let next_flow = FlowId::new(5).expect("flow");
        let mut flow = FlowCtx::new(conn_id, flow_id, Timestamp::new(7), 1_u32);
        let stale = flow.token();
        flow.begin_step().expect("idle");
        assert_eq!(
            flow.reset(conn_id, next_flow, Timestamp::new(9), 2),
            Err(CtxError::Active)
        );
        flow.end_step();
        let generation = flow
            .reset(conn_id, next_flow, Timestamp::new(9), 2)
            .expect("reset");
        assert_eq!(generation.get(), 2);
        assert_eq!(flow.flow_id(), next_flow);
        assert_eq!(*flow.state(), 2);
        assert_eq!(flow.validate(stale), Err(CtxError::WrongContext));
        let current = flow.token();
        assert_eq!(flow.validate(current), Ok(()));
        let wrong_generation = FlowToken {
            generation: Generation::new(1).expect("gen"),
            ..current
        };
        assert_eq!(
            flow.validate(wrong_generation),
            Err(CtxError::StaleGeneration)
        );
    }
}
