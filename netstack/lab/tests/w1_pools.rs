#![cfg(feature = "compio-tests")]

use leas_net::contract::{Lease, LeaseError};
use leas_net::runtime::pool::{BufferClass, PoolToken, ShardBufferPool};

#[test]
fn fixed_class_pool_enforces_n_and_n_plus_one_and_rejects_in_flight_reuse() {
    let pool = ShardBufferPool::<16, 2>::new(&[BufferClass::new(8, 1), BufferClass::new(16, 1)])
        .expect("pool");
    assert_eq!(pool.slot_count(), 2);
    let small = pool.try_acquire(4).expect("small");
    let large = pool.try_acquire(9).expect("large");
    assert_eq!(small.capacity(), 8);
    assert_eq!(large.capacity(), 16);
    assert_eq!(pool.try_acquire(1).err(), Some(LeaseError::Exhausted));
    assert_eq!(pool.try_acquire(17).err(), Some(LeaseError::InvalidRange));

    let token = small.token();
    assert!(pool.is_current(token));
    let mut small = small;
    drop(large);
    let data = small.take_for_io().expect("take");
    let other = pool.try_acquire(4);
    // Only the large slot is free right now; the in-flight small slot is not.
    assert_eq!(other.as_ref().map(Lease::capacity), Ok(16));
    let res = small.return_from_io(data);
    assert_eq!(res, Ok(()));
    assert!(!small.is_in_flight());
    drop(other.expect("large slot lease"));

    drop(small);
    assert_eq!(pool.active_count(), 0);
    let reused = pool.try_acquire(4).expect("reused");
    assert!(!pool.is_current(token));
    assert!(pool.is_current(reused.token()));
    assert!(reused.token().generation > token.generation);
}

#[test]
fn pool_tokens_are_generation_guarded_and_cancellation_is_lost_not_reissued() {
    let pool = ShardBufferPool::<16, 2>::new(&[BufferClass::new(16, 2)]).expect("pool");
    let mut lease = pool.try_acquire(4).expect("lease");
    let token = lease.token();
    let data = lease.take_for_io().expect("take");
    let (_, token_slot, token_generation) = (token.id, token.slot, token.generation);
    assert!(token_slot < u16::MAX);
    assert!(token_generation > 0);
    assert_eq!(lease.take_for_io().err(), Some(LeaseError::InUse));
    drop(lease);
    assert_eq!(pool.lost_count(), 1);
    assert_eq!(pool.active_count(), 0);
    assert_eq!(pool.available_slots(), 1);
    let _ = data;

    let mut remaining = pool.try_acquire(4).expect("remaining");
    let remaining_token = remaining.token();
    assert!(pool.is_current(remaining_token));
    assert!(!pool.is_current(token));
    let a = remaining.take_for_io().expect("take");
    assert_eq!(remaining.return_from_io(a), Ok(()));
    drop(remaining);
    assert!(!pool.is_current(remaining_token));
    assert_eq!(pool.available_slots(), 1);
}

#[test]
fn pool_tokens_are_scoped_to_their_own_pool() {
    let left = ShardBufferPool::<16, 1>::new(&[BufferClass::new(16, 1)]).expect("left");
    let right = ShardBufferPool::<16, 1>::new(&[BufferClass::new(16, 1)]).expect("right");
    let left_lease = left.try_acquire(8).expect("left lease");
    let right_lease = right.try_acquire(8).expect("right lease");
    assert!(left.is_current(left_lease.token()));
    assert!(right.is_current(right_lease.token()));
    assert!(!left.is_current(right_lease.token()));
    assert!(!right.is_current(left_lease.token()));
}

#[test]
fn separate_shard_pools_are_independent_and_token_slots_do_not_alias() {
    let left = std::thread::spawn(|| {
        let pool = ShardBufferPool::<16, 1>::new(&[BufferClass::new(16, 1)]).expect("left");
        let lease = pool.try_acquire(8).expect("left lease");
        let token = lease.token();
        let current = pool.is_current(token);
        (
            token.slot,
            token.generation,
            current,
            pool.available_slots(),
        )
    });
    let right = std::thread::spawn(|| {
        let pool = ShardBufferPool::<16, 1>::new(&[BufferClass::new(16, 1)]).expect("right");
        let lease = pool.try_acquire(8).expect("right lease");
        let token: PoolToken = lease.token();
        let current = pool.is_current(token);
        (
            token.slot,
            token.generation,
            current,
            pool.available_slots(),
        )
    });
    let left_result = left.join().expect("left thread");
    let right_result = right.join().expect("right thread");
    assert_eq!(left_result, right_result);
}
