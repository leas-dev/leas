//! Bounded connection/flow slot tables with generation-guarded handles.
//!
//! Slots are preallocated at construction. Contexts are reset in place,
//! generations advance on every reuse, and every retained handle has its own
//! identity so one copy cannot release another handle's claim. The last handle
//! cannot be released while its context is active or draining.

use crate::contract::{
    ConnCtx, ConnId, ConnToken, CtxError, FlowCtx, FlowId, FlowToken, Timestamp,
};

/// Maximum retained handles for one slot.
pub const MAX_HANDLES_PER_SLOT: usize = 8;

/// Typed slot-table error.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SlotError {
    /// No reusable slot is available.
    Exhausted,
    /// The handle token or handle identity no longer matches.
    Stale,
    /// The context still has an active step or drain and cannot be reused.
    InUse,
    /// A slot already has the maximum number of retained handles.
    HandleLimit,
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
    handle_id: u32,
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

    /// Unique identity of this retained handle.
    #[must_use]
    pub const fn handle_id(self) -> u32 {
        self.handle_id
    }
}

struct ConnEntry<S> {
    ctx: Option<ConnCtx<S>>,
    handle_ids: [u32; MAX_HANDLES_PER_SLOT],
    handle_count: u8,
    next_handle_id: u32,
}

impl<S> ConnEntry<S> {
    const fn new() -> Self {
        Self {
            ctx: None,
            handle_ids: [0; MAX_HANDLES_PER_SLOT],
            handle_count: 0,
            next_handle_id: 1,
        }
    }

    fn contains_handle(&self, handle_id: u32) -> bool {
        self.handle_ids[..usize::from(self.handle_count)].contains(&handle_id)
    }

    fn push_handle(&mut self, handle_id: u32) -> Result<(), SlotError> {
        let count = usize::from(self.handle_count);
        if count >= MAX_HANDLES_PER_SLOT {
            return Err(SlotError::HandleLimit);
        }
        self.handle_ids[count] = handle_id;
        self.handle_count = self
            .handle_count
            .checked_add(1)
            .ok_or(SlotError::Overflow)?;
        Ok(())
    }

    fn remove_handle(&mut self, handle_id: u32) -> Result<(), SlotError> {
        let count = usize::from(self.handle_count);
        let position = self.handle_ids[..count]
            .iter()
            .position(|candidate| *candidate == handle_id)
            .ok_or(SlotError::Stale)?;
        self.handle_ids[position] = self.handle_ids[count - 1];
        self.handle_ids[count - 1] = 0;
        self.handle_count = self.handle_count.saturating_sub(1);
        Ok(())
    }

    fn take_next_handle_id(&mut self) -> Result<u32, SlotError> {
        let id = self.next_handle_id;
        self.next_handle_id = id.checked_add(1).ok_or(SlotError::Overflow)?;
        Ok(id)
    }
}

/// Bounded table of pooled connection contexts.
pub struct ConnSlotTable<S, const CAPACITY: usize> {
    slots: [ConnEntry<S>; CAPACITY],
    next_id: u64,
}

impl<S, const CAPACITY: usize> ConnSlotTable<S, CAPACITY> {
    /// Preallocate the compile-time connection slots.
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| ConnEntry::new()),
            next_id: 1,
        }
    }

    /// Configured capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        CAPACITY
    }

    /// Number of handles currently retained across all slots.
    #[must_use]
    pub fn retained_handles(&self) -> usize {
        self.slots
            .iter()
            .map(|entry| usize::from(entry.handle_count))
            .sum()
    }

    fn next_conn_id(&mut self) -> Result<ConnId, SlotError> {
        let id = ConnId::new(self.next_id).ok_or(SlotError::Overflow)?;
        self.next_id = self.next_id.checked_add(1).ok_or(SlotError::Overflow)?;
        Ok(id)
    }

    /// Allocate or reset a free slot with `state`.
    pub fn alloc(&mut self, state: S) -> Result<ConnSlotHandle, SlotError> {
        let mut blocked = false;
        for index in 0..self.slots.len() {
            let entry = &self.slots[index];
            if entry.handle_count != 0 {
                continue;
            }
            if let Some(ctx) = &entry.ctx
                && (ctx.is_active() || ctx.is_draining())
            {
                blocked = true;
                continue;
            }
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
            let handle_id = entry.take_next_handle_id()?;
            entry.push_handle(handle_id)?;
            return Ok(ConnSlotHandle {
                index,
                token,
                handle_id,
            });
        }
        Err(if blocked {
            SlotError::InUse
        } else {
            SlotError::Exhausted
        })
    }

    fn validate_entry(&self, handle: ConnSlotHandle) -> Result<(), SlotError> {
        let entry = self.slots.get(handle.index).ok_or(SlotError::Stale)?;
        if entry.handle_count == 0 || !entry.contains_handle(handle.handle_id) {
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

    /// Retain another, independently releasable handle to the live slot.
    pub fn retain(&mut self, handle: ConnSlotHandle) -> Result<ConnSlotHandle, SlotError> {
        self.validate_entry(handle)?;
        let entry = self.slots.get_mut(handle.index).ok_or(SlotError::Stale)?;
        let handle_id = entry.take_next_handle_id()?;
        entry.push_handle(handle_id)?;
        Ok(ConnSlotHandle {
            handle_id,
            ..handle
        })
    }

    /// Release one handle; the slot becomes reusable after the last release.
    ///
    /// Releasing the last handle is refused while the context is active or
    /// draining so the slot cannot become an unrecoverable wedge.
    pub fn release(&mut self, handle: ConnSlotHandle) -> Result<(), SlotError> {
        self.validate_entry(handle)?;
        let entry = self.slots.get_mut(handle.index).ok_or(SlotError::Stale)?;
        if entry.handle_count == 1
            && entry
                .ctx
                .as_ref()
                .is_some_and(|ctx| ctx.is_active() || ctx.is_draining())
        {
            return Err(SlotError::InUse);
        }
        entry.remove_handle(handle.handle_id)
    }
}

impl<S, const CAPACITY: usize> Default for ConnSlotTable<S, CAPACITY> {
    fn default() -> Self {
        Self::new()
    }
}

/// Handle to one generation of a flow slot.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FlowSlotHandle {
    index: usize,
    token: FlowToken,
    handle_id: u32,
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

    /// Unique identity of this retained handle.
    #[must_use]
    pub const fn handle_id(self) -> u32 {
        self.handle_id
    }
}

struct FlowEntry<F> {
    ctx: Option<FlowCtx<F>>,
    handle_ids: [u32; MAX_HANDLES_PER_SLOT],
    handle_count: u8,
    next_handle_id: u32,
}

impl<F> FlowEntry<F> {
    const fn new() -> Self {
        Self {
            ctx: None,
            handle_ids: [0; MAX_HANDLES_PER_SLOT],
            handle_count: 0,
            next_handle_id: 1,
        }
    }

    fn contains_handle(&self, handle_id: u32) -> bool {
        self.handle_ids[..usize::from(self.handle_count)].contains(&handle_id)
    }

    fn push_handle(&mut self, handle_id: u32) -> Result<(), SlotError> {
        let count = usize::from(self.handle_count);
        if count >= MAX_HANDLES_PER_SLOT {
            return Err(SlotError::HandleLimit);
        }
        self.handle_ids[count] = handle_id;
        self.handle_count = self
            .handle_count
            .checked_add(1)
            .ok_or(SlotError::Overflow)?;
        Ok(())
    }

    fn remove_handle(&mut self, handle_id: u32) -> Result<(), SlotError> {
        let count = usize::from(self.handle_count);
        let position = self.handle_ids[..count]
            .iter()
            .position(|candidate| *candidate == handle_id)
            .ok_or(SlotError::Stale)?;
        self.handle_ids[position] = self.handle_ids[count - 1];
        self.handle_ids[count - 1] = 0;
        self.handle_count = self.handle_count.saturating_sub(1);
        Ok(())
    }

    fn take_next_handle_id(&mut self) -> Result<u32, SlotError> {
        let id = self.next_handle_id;
        self.next_handle_id = id.checked_add(1).ok_or(SlotError::Overflow)?;
        Ok(id)
    }
}

/// Bounded table of pooled flow contexts, typically one table per connection
/// or one shard-wide table with caller-side per-connection capacity bounds.
pub struct FlowSlotTable<F, const CAPACITY: usize> {
    slots: [FlowEntry<F>; CAPACITY],
    next_id: u64,
}

impl<F, const CAPACITY: usize> FlowSlotTable<F, CAPACITY> {
    /// Preallocate the compile-time flow slots.
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| FlowEntry::new()),
            next_id: 1,
        }
    }

    /// Configured capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        CAPACITY
    }

    /// Number of retained flow handles.
    #[must_use]
    pub fn retained_handles(&self) -> usize {
        self.slots
            .iter()
            .map(|entry| usize::from(entry.handle_count))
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
        let mut blocked = false;
        for index in 0..self.slots.len() {
            let entry = &self.slots[index];
            if entry.handle_count != 0 {
                continue;
            }
            if let Some(ctx) = &entry.ctx
                && (ctx.is_active() || ctx.is_draining())
            {
                blocked = true;
                continue;
            }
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
            let handle_id = entry.take_next_handle_id()?;
            entry.push_handle(handle_id)?;
            return Ok(FlowSlotHandle {
                index,
                token,
                handle_id,
            });
        }
        Err(if blocked {
            SlotError::InUse
        } else {
            SlotError::Exhausted
        })
    }

    fn validate_entry(&self, handle: FlowSlotHandle) -> Result<(), SlotError> {
        let entry = self.slots.get(handle.index).ok_or(SlotError::Stale)?;
        if entry.handle_count == 0 || !entry.contains_handle(handle.handle_id) {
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

    /// Retain another, independently releasable handle to the live flow.
    pub fn retain(&mut self, handle: FlowSlotHandle) -> Result<FlowSlotHandle, SlotError> {
        self.validate_entry(handle)?;
        let entry = self.slots.get_mut(handle.index).ok_or(SlotError::Stale)?;
        let handle_id = entry.take_next_handle_id()?;
        entry.push_handle(handle_id)?;
        Ok(FlowSlotHandle {
            handle_id,
            ..handle
        })
    }

    /// Release one flow handle, refusing the last release while active/draining.
    pub fn release(&mut self, handle: FlowSlotHandle) -> Result<(), SlotError> {
        self.validate_entry(handle)?;
        let entry = self.slots.get_mut(handle.index).ok_or(SlotError::Stale)?;
        if entry.handle_count == 1
            && entry
                .ctx
                .as_ref()
                .is_some_and(|ctx| ctx.is_active() || ctx.is_draining())
        {
            return Err(SlotError::InUse);
        }
        entry.remove_handle(handle.handle_id)
    }
}

impl<F, const CAPACITY: usize> Default for FlowSlotTable<F, CAPACITY> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{ConnSlotTable, FlowSlotTable, SlotError};
    use crate::contract::{ConnId, Timestamp};

    #[test]
    fn conn_slots_bound_capacity_retain_handles_and_reject_stale_tokens() {
        let mut table = ConnSlotTable::<u32, 2>::new();
        let first = table.alloc(10_u32).expect("first");
        let retained = table.retain(first).expect("retain");
        assert_ne!(first.handle_id(), retained.handle_id());
        let second = table.alloc(20_u32).expect("second");
        assert_eq!(table.alloc(30), Err(SlotError::Exhausted));
        assert_eq!(table.retained_handles(), 3);
        table.release(first).expect("release first");
        assert_eq!(table.get_mut(first).err(), Some(SlotError::Stale));
        assert_eq!(table.get_mut(retained).map(|ctx| *ctx.state()), Ok(10));
        assert_eq!(table.release(first).err(), Some(SlotError::Stale));
        table.release(retained).expect("release retained");
        assert_eq!(table.get_mut(retained).err(), Some(SlotError::Stale));
        let reused = table.alloc(30).expect("reused");
        assert_eq!(reused.index(), first.index());
        assert_eq!(table.get_mut(first).err(), Some(SlotError::Stale));
        assert_eq!(table.get_mut(reused).map(|ctx| *ctx.state()), Ok(30));
        assert!(reused.token().generation > first.token().generation);
        assert_eq!(table.get_mut(second).map(|ctx| *ctx.state()), Ok(20));
    }

    #[test]
    fn duplicate_release_of_one_copy_cannot_recycle_retained_slot() {
        let mut table = ConnSlotTable::<u32, 1>::new();
        let handle = table.alloc(1_u32).expect("alloc");
        let retained = table.retain(handle).expect("retain");
        table.release(handle).expect("release original");
        assert_eq!(table.release(handle), Err(SlotError::Stale));
        assert_eq!(table.get(handle).err(), Some(SlotError::Stale));
        assert_eq!(table.get(retained).map(|ctx| *ctx.state()), Ok(1));
        assert_eq!(table.alloc(2), Err(SlotError::Exhausted));
        table.release(retained).expect("release retained");
        assert_eq!(table.alloc(2).map(super::ConnSlotHandle::index), Ok(0));
    }

    #[test]
    fn active_or_draining_context_refuses_last_release_and_does_not_wedge_table() {
        let mut table = ConnSlotTable::<u32, 2>::new();
        let first = table.alloc(10_u32).expect("first");
        table
            .get_mut(first)
            .expect("ctx")
            .begin_step()
            .expect("step");
        assert_eq!(table.release(first), Err(SlotError::InUse));
        let second = table.alloc(20_u32).expect("second");
        assert_eq!(second.index(), 1);
        table.get_mut(first).expect("ctx").end_step();
        table.release(first).expect("release first");
        let reused = table.alloc(30_u32).expect("reused");
        assert_eq!(reused.index(), 0);
        assert!(reused.token().generation > first.token().generation);
        table.release(second).expect("release second");
        table.release(reused).expect("release reused");

        let mut flow_table = FlowSlotTable::<u32, 2>::new();
        let conn = ConnId::new(1).expect("conn");
        let flow = flow_table
            .alloc(conn, Timestamp::ZERO, 1_u32)
            .expect("flow");
        flow_table
            .get_mut(flow)
            .expect("ctx")
            .begin_drain()
            .expect("drain");
        assert_eq!(flow_table.release(flow), Err(SlotError::InUse));
        let other_flow = flow_table
            .alloc(conn, Timestamp::ZERO, 2_u32)
            .expect("other flow");
        assert_eq!(other_flow.index(), 1);
        flow_table.get_mut(flow).expect("ctx").end_drain();
        flow_table.release(flow).expect("release flow");
        flow_table.release(other_flow).expect("release other");
    }

    #[test]
    fn flow_slots_are_bounded_and_generation_guarded() {
        let mut table = FlowSlotTable::<u32, 1>::new();
        let conn = ConnId::new(1).expect("conn");
        let first = table.alloc(conn, Timestamp::new(1), 5_u32).expect("first");
        let retained = table.retain(first).expect("retain");
        assert_ne!(first.handle_id(), retained.handle_id());
        assert_eq!(
            table.alloc(conn, Timestamp::new(2), 6).err(),
            Some(SlotError::Exhausted)
        );
        table.release(first).expect("release");
        assert_eq!(table.get_mut(first).err(), Some(SlotError::Stale));
        assert_eq!(table.get_mut(retained).map(|ctx| *ctx.state()), Ok(5));
        table.release(retained).expect("release retained");
        let second = table.alloc(conn, Timestamp::new(3), 7).expect("second");
        assert!(second.token().generation > first.token().generation);
        assert_eq!(table.get_mut(first).err(), Some(SlotError::Stale));
        assert_eq!(table.get_mut(second).map(|ctx| *ctx.state()), Ok(7));
    }
}
