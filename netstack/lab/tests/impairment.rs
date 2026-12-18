use leas_net::contract::Timestamp;
use leas_net_lab::path::{Direction, DropReason, PathConfig, PathDecision, PathModel};

#[test]
fn all_impairment_boundaries_are_typed_and_deterministic() {
    let config = PathConfig {
        delay_ns: 10,
        jitter_ns: 0,
        loss_up_ppm: 1_000_000,
        duplicate_ppm: 1_000_000,
        reorder_ppm: 1_000_000,
        reorder_extra_ns: 7,
        duplicate_delay_ns: 5,
        max_qps: 3,
        max_payload: 20,
        truncate_to: Some(4),
        ..PathConfig::default()
    };
    let mut left = PathModel::new(config, 123);
    let mut right = PathModel::new(config, 123);
    let now = Timestamp::new(100);
    assert_eq!(
        left.send(Direction::Up, now, 21),
        PathDecision::Drop(DropReason::TooLarge)
    );
    assert_eq!(
        left.send(Direction::Up, now, 19),
        PathDecision::Drop(DropReason::Loss)
    );
    assert_eq!(
        left.send(Direction::Up, now, 10),
        PathDecision::Drop(DropReason::Loss)
    );
    assert_eq!(
        left.send(Direction::Down, now, 10),
        PathDecision::Deliver {
            at: Timestamp::new(117),
            duplicate_at: Some(Timestamp::new(122)),
            delivered_len: 4,
        }
    );
    assert_eq!(
        left.send(Direction::Down, now, 10),
        PathDecision::Drop(DropReason::RateLimit)
    );

    // Independent model with the same seed sees the same decisions.
    assert_eq!(
        right.send(Direction::Up, now, 21),
        PathDecision::Drop(DropReason::TooLarge)
    );
    assert_eq!(
        right.send(Direction::Up, now, 19),
        PathDecision::Drop(DropReason::Loss)
    );
    assert_eq!(
        right.send(Direction::Up, now, 10),
        PathDecision::Drop(DropReason::Loss)
    );
    assert_eq!(
        right.send(Direction::Down, now, 10),
        PathDecision::Deliver {
            at: Timestamp::new(117),
            duplicate_at: Some(Timestamp::new(122)),
            delivered_len: 4,
        }
    );
    assert_eq!(
        right.send(Direction::Down, now, 10),
        PathDecision::Drop(DropReason::RateLimit)
    );
    assert_eq!(left.stats(), right.stats());
    assert_eq!(left.stats().dropped_too_large, 1);
    assert_eq!(left.stats().dropped_loss, 2);
    assert_eq!(left.stats().dropped_rate_limit, 1);
    assert_eq!(left.stats().duplicated, 1);
    assert_eq!(left.stats().reordered, 1);
    assert_eq!(left.stats().truncated, 1);
}

#[test]
fn delay_and_jitter_stay_in_bounds() {
    let config = PathConfig {
        delay_ns: 50,
        jitter_ns: 25,
        ..PathConfig::default()
    };
    let mut model = PathModel::new(config, 7);
    let start = Timestamp::new(1000);
    for _ in 0..32 {
        match model.send(Direction::Up, start, 8) {
            PathDecision::Deliver { at, .. } => {
                assert!(at.as_nanos() >= 1050 && at.as_nanos() <= 1075);
            }
            PathDecision::Drop(reason) => panic!("expected delivery, got drop {reason:?}"),
        }
    }
    assert_eq!(model.stats().delivered, 32);
}
