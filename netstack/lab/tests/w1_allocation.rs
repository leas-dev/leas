#![cfg(feature = "compio-tests")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

use leas_net::contract::{ConnCtx, ConnId, Deadline, Lease, Timestamp};
use leas_net::health::{HealthCounters, HealthEvent, HealthKind, HealthSink};
use leas_net::runtime::pool::{BufferClass, ShardBufferPool};
use leas_net::runtime::shard::Shard;
use leas_net::runtime::timer::{TimerKey, TimerWheel};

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
fn warmed_w1_pool_timer_health_and_context_operations_allocate_zero() {
    let pool = ShardBufferPool::<64, 4>::new(&[BufferClass::new(16, 2), BufferClass::new(64, 2)])
        .expect("pool");
    let mut wheel = TimerWheel::<8>::new();
    let mut shard = Shard::<4>::new();
    let shard_key = TimerKey::new(ConnId::new(3).expect("conn"), None, 1);
    let timer_key = TimerKey::new(
        ConnId::new(1).expect("conn"),
        Some(leas_net::contract::FlowId::new(1).expect("flow")),
        0,
    );
    let layer = leas_net::contract::LayerId::new(1).expect("layer");
    let conn_id = ConnId::new(1).expect("conn");
    let mut context = ConnCtx::new(conn_id, 0_u32);
    let mut counters = HealthCounters::new();
    let mut event_storage =
        [HealthEvent::new(layer, conn_id, 0, Timestamp::ZERO, HealthKind::Progress, 0); 4];
    let mut other_conn = ConnId::new(2).expect("conn");

    // Warm up all paths and preallocate any lazily initialized state.
    for iteration in 0..8_u64 {
        let mut lease = pool.try_acquire(8).expect("warm lease");
        lease.with_mut(|bytes| bytes[0] = 1);
        let data = lease.take_for_io().expect("take");
        lease.return_from_io(data).expect("return");
        drop(lease);
        let deadline = Deadline::new(Timestamp::new(iteration + 1));
        wheel.arm(timer_key, deadline).expect("arm");
        wheel.reschedule(timer_key, deadline).expect("reschedule");
        assert_eq!(wheel.pop_due(deadline.at()), Some(timer_key));
        let mut sink = HealthSink::new(&mut event_storage);
        let event = HealthEvent::new(
            layer,
            conn_id,
            0,
            Timestamp::new(iteration),
            HealthKind::Progress,
            1,
        );
        sink.emit(event, &mut counters).expect("emit");
        let _ = context.reset(other_conn, u32::try_from(iteration).unwrap_or(0));
        other_conn = context.conn_id();
    }

    let before = ALLOCATIONS.load(Ordering::SeqCst);
    for iteration in 0..128_u64 {
        let mut lease = pool.try_acquire(8).expect("lease");
        black_box(lease.token());
        lease.with_mut(|bytes| bytes[..4].copy_from_slice(b"test"));
        let data = lease.take_for_io().expect("take");
        black_box(data.len());
        lease.return_from_io(data).expect("return");
        black_box(lease.with_slice(|bytes| bytes[0]));
        drop(lease);

        let deadline = Deadline::new(Timestamp::new(iteration + 10));
        let token = wheel.arm(timer_key, deadline).expect("arm");
        black_box(token.seq);
        let token = wheel.reschedule(timer_key, deadline).expect("reschedule");
        black_box(token.seq);
        black_box(wheel.next_deadline());
        black_box(wheel.pop_due(deadline.at()));
        shard
            .arm_timer(shard_key, Deadline::new(Timestamp::new(iteration + 2000)))
            .expect("shard arm");
        black_box(
            shard
                .fire_due(Timestamp::new(iteration + 2000))
                .expect("shard fire"),
        );
        let _ = black_box(shard.cancel_timer(shard_key));

        let mut sink = HealthSink::new(&mut event_storage);
        let event = HealthEvent::new(
            layer,
            conn_id,
            iteration,
            Timestamp::new(iteration),
            HealthKind::Progress,
            1,
        );
        sink.emit(event, &mut counters).expect("emit");
        let _ = context.reset(other_conn, u32::try_from(iteration).unwrap_or(0));
        other_conn = context.conn_id();
    }
    let after = ALLOCATIONS.load(Ordering::SeqCst);
    assert_eq!(
        after - before,
        0,
        "warmed W1 pool/timer/health/context operations must not allocate"
    );
}
