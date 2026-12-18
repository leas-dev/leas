//! Bounded connection/flow slot tables with generation-guarded handles.
//!
//! Slots are preallocated at construction. Contexts are reset in place,
//! generations advance on every reuse, and retained handles keep a slot from
//! being recycled.

use crate::contract::{
    ConnCtx, ConnId, ConnToken, CtxError, FlowCtx, FlowId, FlowToken, Timestamp,
};

/// Typed slot-table error.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SlotError {
    /// No reusable slot is available.
    Exhausted,
    /// The handle token no longer matches the active generation.
    Stale,
    /// The context still has an active step or drain and cannot be reused.
    InUse,
    /// Identifier or handle-count space overflowed.
    Overflow,
}

impl From<CtxError> for SlotError {
    fn from(error: CtxError) -> Self {
        match error {
            CtxError::Active | CtxError::Draining => Self::InUse,
            CtxError::GenerationOverflow | CtxError::StaleGeneration | CtxError::WrongContext => {
                Self::Stale
            }
        }
    }
}

/// Handle to one generation of a connection slot.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ConnSlotHandle {
    index: usize,
    token: ConnToken,
}

impl ConnSlotHandle {
    /// Current connection token carried by this handle.
    #[must_use]
    pub const fn token(self) -> ConnToken {
        self.token
    }

    /// Slot index within the table.
    #[must_use]
    pub const fn index(self) -> usize {
        self.index
    }
}

struct ConnEntry<S> {
    ctx: Option<ConnCtx<S>>,
    handles: u16,
}

/// Bounded table of pooled connection contexts.
pub struct ConnSlotTable<S> {
    slots: Vec<ConnEntry<S>>,
    next_id: u64,
}

impl<S> ConnSlotTable<S> {
    /// Preallocate `capacity` connection slots.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            slots: (0..capacity)
                .map(|_| ConnEntry {
                    ctx: None,
                    handles: 0,
                })
                .collect(),
            next_id: 1,
        }
    }

    /// Configured capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Number of handles currently retained across all slots.
    #[must_use]
    pub fn retained_handles(&self) -> usize {
        self.slots
            .iter()
            .map(|entry| usize::from(entry.handles))
            .sum()
    }

    fn next_conn_id(&mut self) -> Result<ConnId, SlotError> {
        let id = ConnId::new(self.next_id).ok_or(SlotError::Overflow)?;
        self.next_id = self.next_id.checked_add(1).ok_or(SlotError::Overflow)?;
        Ok(id)
    }

    /// Allocate or reset a slot with `state`.
    pub fn alloc(&mut self, state: S) -> Result<ConnSlotHandle, SlotError> {
        let Some(index) = self.slots.iter().position(|entry| entry.handles == 0) else {
            return Err(SlotError::Exhausted);
        };
        let conn_id = self.next_conn_id()?;
        let entry = &mut self.slots[index];
        let token = if let Some(ctx) = &mut entry.ctx {
            let generation = ctx.reset(conn_id, state)?;
            ConnToken {
                conn_id,
                generation,
            }
        } else {
            let ctx = ConnCtx::new(conn_id, state);
            let token = ctx.token();
            entry.ctx = Some(ctx);
            token
        };
        entry.handles = 1;
        Ok(ConnSlotHandle { index, token })
    }

    fn validate_entry(&self, handle: ConnSlotHandle) -> Result<(), SlotError> {
        let entry = self.slots.get(handle.index).ok_or(SlotError::Stale)?;
        if entry.handles == 0 {
            return Err(SlotError::Stale);
        }
        let ctx = entry.ctx.as_ref().ok_or(SlotError::Stale)?;
        if ctx.token() != handle.token {
            return Err(SlotError::Stale);
        }
        Ok(())
    }

    /// Mutable context for a valid handle.
    pub fn get_mut(&mut self, handle: ConnSlotHandle) -> Result<&mut ConnCtx<S>, SlotError> {
        self.validate_entry(handle)?;
        self.slots
            .get_mut(handle.index)
            .and_then(|entry| entry.ctx.as_mut())
            .ok_or(SlotError::Stale)
    }

    /// Shared context for a valid handle.
    pub fn get(&self, handle: ConnSlotHandle) -> Result<&ConnCtx<S>, SlotError> {
        self.validate_entry(handle)?;
        self.slots
            .get(handle.index)
            .and_then(|entry| entry.ctx.as_ref())
            .ok_or(SlotError::Stale)
    }

    /// Retain another handle to the same live slot generation.
    pub fn retain(&mut self, handle: ConnSlotHandle) -> Result<ConnSlotHandle, SlotError> {
        self.validate_entry(handle)?;
        let entry = self.slots.get_mut(handle.index).ok_or(SlotError::Stale)?;
        entry.handles = entry.handles.checked_add(1).ok_or(SlotError::Overflow)?;
        Ok(handle)
    }

    /// Release one handle; the slot becomes reusable after the last release.
    pub fn release(&mut self, handle: ConnSlotHandle) -> Result<(), SlotError> {
        self.validate_entry(handle)?;
        let entry = self.slots.get_mut(handle.index).ok_or(SlotError::Stale)?;
        entry.handles = entry.handles.saturating_sub(1);
        Ok(())
    }
}

/// Handle to one generation of a flow slot.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FlowSlotHandle {
    index: usize,
    token: FlowToken,
}

impl FlowSlotHandle {
    /// Current flow token carried by this handle.
    #[must_use]
    pub const fn token(self) -> FlowToken {
        self.token
    }

    /// Slot index within the table.
    #[must_use]
    pub const fn index(self) -> usize {
        self.index
    }
}

struct FlowEntry<F> {
    ctx: Option<FlowCtx<F>>,
    handles: u16,
}

/// Bounded table of pooled flow contexts, typically one table per connection
/// or one shard-wide table with caller-side per-connection capacity bounds.
pub struct FlowSlotTable<F> {
    slots: Vec<FlowEntry<F>>,
    next_id: u64,
}

impl<F> FlowSlotTable<F> {
    /// Preallocate `capacity` flow slots.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            slots: (0..capacity)
                .map(|_| FlowEntry {
                    ctx: None,
                    handles: 0,
                })
                .collect(),
            next_id: 1,
        }
    }

    /// Configured capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Number of retained flow handles.
    #[must_use]
    pub fn retained_handles(&self) -> usize {
        self.slots
            .iter()
            .map(|entry| usize::from(entry.handles))
            .sum()
    }

    fn next_flow_id(&mut self) -> Result<FlowId, SlotError> {
        let id = FlowId::new(self.next_id).ok_or(SlotError::Overflow)?;
        self.next_id = self.next_id.checked_add(1).ok_or(SlotError::Overflow)?;
        Ok(id)
    }

    /// Allocate or reset a flow slot.
    pub fn alloc(
        &mut self,
        conn_id: ConnId,
        started_at: Timestamp,
        state: F,
    ) -> Result<FlowSlotHandle, SlotError> {
        let Some(index) = self.slots.iter().position(|entry| entry.handles == 0) else {
            return Err(SlotError::Exhausted);
        };
        let flow_id = self.next_flow_id()?;
        let entry = &mut self.slots[index];
        let token = if let Some(ctx) = &mut entry.ctx {
            let generation = ctx.reset(conn_id, flow_id, started_at, state)?;
            FlowToken {
                conn_id,
                flow_id,
                generation,
            }
        } else {
            let ctx = FlowCtx::new(conn_id, flow_id, started_at, state);
            let token = ctx.token();
            entry.ctx = Some(ctx);
            token
        };
        entry.handles = 1;
        Ok(FlowSlotHandle { index, token })
    }

    fn validate_entry(&self, handle: FlowSlotHandle) -> Result<(), SlotError> {
        let entry = self.slots.get(handle.index).ok_or(SlotError::Stale)?;
        if entry.handles == 0 {
            return Err(SlotError::Stale);
        }
        let ctx = entry.ctx.as_ref().ok_or(SlotError::Stale)?;
        if ctx.token() != handle.token {
            return Err(SlotError::Stale);
        }
        Ok(())
    }

    /// Mutable context for a valid handle.
    pub fn get_mut(&mut self, handle: FlowSlotHandle) -> Result<&mut FlowCtx<F>, SlotError> {
        self.validate_entry(handle)?;
        self.slots
            .get_mut(handle.index)
            .and_then(|entry| entry.ctx.as_mut())
            .ok_or(SlotError::Stale)
    }

    /// Shared context for a valid handle.
    pub fn get(&self, handle: FlowSlotHandle) -> Result<&FlowCtx<F>, SlotError> {
        self.validate_entry(handle)?;
        self.slots
            .get(handle.index)
            .and_then(|entry| entry.ctx.as_ref())
            .ok_or(SlotError::Stale)
    }

    /// Retain another handle to the live flow generation.
    pub fn retain(&mut self, handle: FlowSlotHandle) -> Result<FlowSlotHandle, SlotError> {
        self.validate_entry(handle)?;
        let entry = self.slots.get_mut(handle.index).ok_or(SlotError::Stale)?;
        entry.handles = entry.handles.checked_add(1).ok_or(SlotError::Overflow)?;
        Ok(handle)
    }

    /// Release one flow handle.
    pub fn release(&mut self, handle: FlowSlotHandle) -> Result<(), SlotError> {
        self.validate_entry(handle)?;
        let entry = self.slots.get_mut(handle.index).ok_or(SlotError::Stale)?;
        entry.handles = entry.handles.saturating_sub(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{ConnSlotTable, FlowSlotTable, SlotError};
    use crate::contract::{ConnId, Timestamp};

    #[test]
    fn conn_slots_bound_capacity_retain_handles_and_reject_stale_tokens() {
        let mut table = ConnSlotTable::new(2);
        let first = table.alloc(10_u32).expect("first");
        let retained = table.retain(first).expect("retain");
        let second = table.alloc(20_u32).expect("second");
        assert_eq!(table.alloc(30), Err(SlotError::Exhausted));
        assert_eq!(table.retained_handles(), 3);
        table.release(first).expect("release first");
        assert_eq!(table.get_mut(first).map(|ctx| *ctx.state()), Ok(10));
        assert_eq!(table.get_mut(retained).map(|ctx| *ctx.state()), Ok(10));
        table.release(retained).expect("release retained");
        assert_eq!(table.get_mut(first).err(), Some(SlotError::Stale));
        let reused = table.alloc(30).expect("reused");
        assert_eq!(reused.index(), first.index());
        assert_eq!(table.get_mut(first).err(), Some(SlotError::Stale));
        assert_eq!(table.get_mut(reused).map(|ctx| *ctx.state()), Ok(30));
        assert!(reused.token().generation > first.token().generation);
        assert_eq!(table.get_mut(second).map(|ctx| *ctx.state()), Ok(20));
    }

    #[test]
    fn flow_slots_are_bounded_and_generation_guarded() {
        let mut table = FlowSlotTable::new(1);
        let conn = ConnId::new(1).expect("conn");
        let first = table.alloc(conn, Timestamp::new(1), 5_u32).expect("first");
        assert_eq!(
            table.alloc(conn, Timestamp::new(2), 6).err(),
            Some(SlotError::Exhausted)
        );
        table.release(first).expect("release");
        assert_eq!(table.get_mut(first).err(), Some(SlotError::Stale));
        let second = table.alloc(conn, Timestamp::new(3), 7).expect("second");
        assert!(second.token().generation > first.token().generation);
        assert_eq!(table.get_mut(first).err(), Some(SlotError::Stale));
        assert_eq!(table.get_mut(second).map(|ctx| *ctx.state()), Ok(7));
    }
}
