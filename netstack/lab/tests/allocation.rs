//! Counting-allocator proof for warmed Lab runner, pool, and path operations.

mod support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

use leas_net::contract::{ConnCtx, ConnId, Lease, LeaseSource, StepFlags, Timestamp};
use leas_net::health::HealthCounters;
use leas_net_lab::path::{Direction, PathConfig, PathModel};
use leas_net_lab::runner::Runner;
use leas_net_lab::scenario::{Expectation, Scenario};
use leas_net_lab::slots::FixedLeasePool;
use leas_net_lab::verdict::Verdict;
use support::{FixtureLayer, fixture_buffers, test_credits, view};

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

#[test]
fn warmed_lab_runner_pool_path_and_trace_allocate_zero() {
    let mut scenario = Scenario::new(31);
    scenario.max_steps = 128;
    scenario.expectation = Expectation::default();
    let mut runner = Runner::new(scenario).expect("scenario");
    let mut layer = FixtureLayer::new();
    let mut conn = ConnCtx::new(ConnId::new(1).expect("conn"), 0_u32);
    let mut counters = HealthCounters::new();
    let (mut out, mut actions, mut events) = fixture_buffers();
    let mut pool = FixedLeasePool::new(2, 16).expect("pool");
    let mut path = PathModel::new(PathConfig::default(), 99);
    let payload = [b'x'; 8];

    // Warmup covers every setup allocation and lazy path.
    for warmup in 0..4_u64 {
        runner
            .drive_step(
                Timestamp::new(warmup + 1),
                &mut layer,
                &mut conn,
                None,
                view(&payload),
                StepFlags::from_bits(StepFlags::READABLE),
                test_credits(),
                &mut out,
                &mut actions,
                &mut events,
                &mut counters,
            )
            .expect("warmup step");
        let mut lease = pool.try_acquire(8).expect("warmup lease");
        lease.with_mut(|bytes| bytes[0] = 1);
        black_box(lease.with_slice(|bytes| bytes[0]));
        lease.release();
        black_box(path.send(Direction::Up, Timestamp::new(warmup), 8));
    }

    let before = ALLOCATIONS.load(Ordering::SeqCst);
    for iteration in 0..64_u64 {
        let now = Timestamp::new(100 + iteration);
        black_box(
            runner
                .drive_step(
                    now,
                    &mut layer,
                    &mut conn,
                    None,
                    view(&payload),
                    StepFlags::from_bits(StepFlags::READABLE),
                    test_credits(),
                    &mut out,
                    &mut actions,
                    &mut events,
                    &mut counters,
                )
                .expect("step"),
        );
        let mut lease = pool.try_acquire(8).expect("lease");
        let token = lease.token();
        black_box(token);
        lease.with_mut(|bytes| bytes[..8].copy_from_slice(&payload));
        black_box(lease.with_slice(|bytes| bytes[0]));
        lease.release();
        black_box(path.send(Direction::Up, now, 8));
    }
    let after = ALLOCATIONS.load(Ordering::SeqCst);
    assert_eq!(
        after - before,
        0,
        "warmed Lab steady-state operations must not allocate"
    );
    assert_eq!(runner.finish().verdict, Verdict::Pass);
}
