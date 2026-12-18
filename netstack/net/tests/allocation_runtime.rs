//! Counting-allocator proof that `leas-net` runtime construction and
//! steady-state operations own no crate allocations.

#![cfg(feature = "std")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

use leas_net::contract::{ConnId, Deadline, Lease, Timestamp};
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
fn allocation_runtime_pool_timer_shard_construct_and_operate_without_allocating() {
    let before = ALLOCATIONS.load(Ordering::SeqCst);
    let pool = ShardBufferPool::<64, 2>::new(&[BufferClass::new(32, 1), BufferClass::new(64, 1)])
        .expect("pool");
    let mut wheel = TimerWheel::<4>::new();
    let mut shard = Shard::<4>::new();

    let mut lease = pool.try_acquire(16).expect("lease");
    lease.with_mut(|bytes| bytes[..4].copy_from_slice(b"test"));
    let data = lease.take_for_io().expect("take");
    lease.return_from_io(data).expect("return");
    black_box(lease.with_slice(|bytes| bytes[0]));
    black_box(lease.token());
    drop(lease);

    let key = TimerKey::new(ConnId::new(1).expect("conn"), None, 0);
    let deadline = Deadline::new(Timestamp::new(10));
    wheel.arm(key, deadline).expect("arm");
    wheel.reschedule(key, deadline).expect("reschedule");
    black_box(wheel.pop_due(deadline.at()));

    shard.arm_timer(key, deadline).expect("shard arm");
    let _ = black_box(shard.fire_due(deadline.at()));
    black_box(pool.active_count());
    black_box(pool.available_slots());

    let after = ALLOCATIONS.load(Ordering::SeqCst);
    assert_eq!(after - before, 0, "crate-owned runtime allocations");
}
