//! Counting-allocator proof for steady-state core contract operations.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

use leas_net::contract::{
    ActionSink, BufferView, ByteRange, ConnCtx, ConnId, Credits, Deadline, Disposition, FlowCtx,
    FlowId, Layer, Lease, LeaseError, LeaseId, LeaseSource, OutputSpan, StepFlags, StepInput,
    StepResult, Timestamp,
};
use leas_net::health::{HealthCounters, HealthEvent, HealthKind, HealthSink};

struct CountingAllocator;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::SeqCst);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::SeqCst);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

/// Inline lease test source; no heap allocation in acquire/release.
struct InlineSource {
    next: Cell<u64>,
}

struct InlineLease {
    id: LeaseId,
    range: ByteRange,
    data: [u8; 64],
}

impl Lease for InlineLease {
    fn id(&self) -> LeaseId {
        self.id
    }

    fn range(&self) -> ByteRange {
        self.range
    }

    fn capacity(&self) -> usize {
        self.data.len()
    }

    fn with_slice<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(&self.data)
    }

    fn with_mut<R>(&mut self, f: impl FnOnce(&mut [u8]) -> R) -> R {
        f(&mut self.data)
    }
}

impl LeaseSource for InlineSource {
    type Lease<'a>
        = InlineLease
    where
        Self: 'a;

    fn try_acquire(&self, min_len: usize) -> Result<Self::Lease<'_>, LeaseError> {
        if min_len == 0 || min_len > 64 {
            return Err(LeaseError::InvalidRange);
        }
        let next = self.next.get();
        let id = LeaseId::new(next).ok_or(LeaseError::Exhausted)?;
        self.next.set(next.saturating_add(1));
        let range = ByteRange::new(0, 64).ok_or(LeaseError::InvalidRange)?;
        Ok(InlineLease {
            id,
            range,
            data: [0; 64],
        })
    }
}

struct FixtureLayer;

impl Layer for FixtureLayer {
    type ConnState = u32;
    type FlowState = u32;
    type Action = u8;
    type Error = u8;

    fn step(
        &mut self,
        now: Timestamp,
        input: StepInput<'_>,
        conn: &mut ConnCtx<Self::ConnState>,
        _flow: Option<&mut FlowCtx<Self::FlowState>>,
        mut out: OutputSpan<'_>,
        actions: &mut ActionSink<'_, Self::Action>,
        events: &mut HealthSink<'_>,
        counters: &mut HealthCounters,
    ) -> StepResult<Self::Error> {
        let written = out.write_prefix(input.data().as_slice());
        let seq = conn.next_event_seq();
        let layer = leas_net::contract::LayerId::new(1).expect("layer");
        let event = HealthEvent::new(layer, conn.conn_id(), seq, now, HealthKind::Progress, 1);
        let _ = events.emit(event, counters);
        let _ = actions.push(1);
        counters.record_step(layer, written, written);
        conn.set_deadline(Deadline::after(now, 1));
        StepResult::new(written, written, Disposition::Progress, conn.deadline())
    }
}

#[test]
fn allocation_steady_state_contract_operations_allocate_zero() {
    let source = InlineSource { next: Cell::new(1) };
    let mut ctx = ConnCtx::new(ConnId::new(1).expect("conn"), 7_u32);
    let flow_id = FlowId::new(1).expect("flow");
    let mut flow = FlowCtx::new(ctx.conn_id(), flow_id, Timestamp::ZERO, 9_u32);
    let mut counters = HealthCounters::new();
    let layer = leas_net::contract::LayerId::new(1).expect("layer");
    let mut events = [HealthEvent::new(
        layer,
        ctx.conn_id(),
        0,
        Timestamp::ZERO,
        HealthKind::Progress,
        0,
    ); 4];
    let mut actions = [0_u8; 4];
    let mut output = [0_u8; 32];
    let input_storage = [b'a'; 16];
    let mut layer_impl = FixtureLayer;

    // Warm up all paths, including the event sink and timer arithmetic.
    for _ in 0..4 {
        let lease = source.try_acquire(8).expect("lease");
        let _ = lease.range();
        lease.release();
        let mut sink = HealthSink::new(&mut events);
        let mut action_sink = ActionSink::new(&mut actions);
        let input = StepInput::new(
            BufferView::new(&input_storage),
            Credits::new(16),
            StepFlags::from_bits(StepFlags::READABLE),
        );
        let _ = layer_impl.step(
            Timestamp::new(1),
            input,
            &mut ctx,
            Some(&mut flow),
            OutputSpan::new(&mut output),
            &mut action_sink,
            &mut sink,
            &mut counters,
        );
        ctx.set_deadline(None);
        ctx.note_progress(Timestamp::new(1));
        ctx.mark_step(Timestamp::new(1));
    }

    let before = ALLOCATIONS.load(Ordering::SeqCst);
    for iteration in 0..64_u64 {
        let now = Timestamp::new(iteration.saturating_add(2));
        let lease = source.try_acquire(8).expect("lease");
        black_box(lease.id());
        black_box(lease.with_slice(<[u8]>::len));
        let mut lease = lease;
        lease.with_mut(|bytes| bytes[0] = 1);
        lease.release();

        ctx.set_deadline(None);
        ctx.note_progress(now);
        ctx.mark_step(now);
        flow.mark_step(now);
        let _ = ctx.next_event_seq();

        let mut sink = HealthSink::new(&mut events);
        let mut action_sink = ActionSink::new(&mut actions);
        let input = StepInput::new(
            BufferView::new(&input_storage),
            Credits::new(16),
            StepFlags::from_bits(StepFlags::READABLE),
        );
        black_box(layer_impl.step(
            now,
            input,
            &mut ctx,
            Some(&mut flow),
            OutputSpan::new(&mut output),
            &mut action_sink,
            &mut sink,
            &mut counters,
        ));
        black_box(ByteRange::new(0, 4).expect("range"));
    }
    let after = ALLOCATIONS.load(Ordering::SeqCst);
    assert_eq!(after - before, 0, "steady-state contract allocations");
}
