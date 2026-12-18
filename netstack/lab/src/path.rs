//! Deterministic per-path impairment model.
//!
//! Models delay, jitter, directional loss, duplication, reorder delay, a
//! one-second rate/QPS window, maximum payload rejection, and truncation.
//! Decisions are deterministic draws from a seeded PRNG.

use leas_net::contract::Timestamp;

use crate::rng::SeededRng;

/// Path direction.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Direction {
    /// Client to server.
    Up,
    /// Server to client.
    Down,
}

/// Configuration for one emulated network path.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PathConfig {
    /// Base one-way delay in nanoseconds.
    pub delay_ns: u64,
    /// Uniform jitter added to delay in nanoseconds.
    pub jitter_ns: u64,
    /// Upstream loss probability in parts per million.
    pub loss_up_ppm: u32,
    /// Downstream loss probability in parts per million.
    pub loss_down_ppm: u32,
    /// Duplication probability in parts per million.
    pub duplicate_ppm: u32,
    /// Probability of adding reorder delay, in parts per million.
    pub reorder_ppm: u32,
    /// Extra delay applied to a reordered packet.
    pub reorder_extra_ns: u64,
    /// Delay between an original packet and its duplicate.
    pub duplicate_delay_ns: u64,
    /// Maximum sends per one-second window; zero means unlimited.
    pub max_qps: u32,
    /// Maximum accepted payload length; zero means unlimited.
    pub max_payload: usize,
    /// Optional truncation length for oversized-but-accepted payloads.
    pub truncate_to: Option<usize>,
}

impl Default for PathConfig {
    fn default() -> Self {
        Self {
            delay_ns: 0,
            jitter_ns: 0,
            loss_up_ppm: 0,
            loss_down_ppm: 0,
            duplicate_ppm: 0,
            reorder_ppm: 0,
            reorder_extra_ns: 1_000_000,
            duplicate_delay_ns: 1_000_000,
            max_qps: 0,
            max_payload: 0,
            truncate_to: None,
        }
    }
}

/// Reason a packet was dropped by the path model.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum DropReason {
    /// Random directional loss.
    Loss,
    /// One-second rate/QPS window exhausted.
    RateLimit,
    /// Payload exceeded `max_payload`.
    TooLarge,
}

/// Decision for one packet send.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum PathDecision {
    /// Drop the packet for a typed reason.
    Drop(DropReason),
    /// Deliver at `at`, optionally duplicate at `duplicate_at`, with effective
    /// payload length `delivered_len`.
    Deliver {
        /// Primary arrival time.
        at: Timestamp,
        /// Duplicate arrival time, if duplicated.
        duplicate_at: Option<Timestamp>,
        /// Effective payload length after optional truncation.
        delivered_len: usize,
    },
}

/// Per-path counters.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct PathStats {
    /// Packets submitted.
    pub sent: u64,
    /// Packets accepted for delivery (including duplicates).
    pub delivered: u64,
    /// Directional loss drops.
    pub dropped_loss: u64,
    /// Rate-limit drops.
    pub dropped_rate_limit: u64,
    /// Oversized drops.
    pub dropped_too_large: u64,
    /// Packets duplicated.
    pub duplicated: u64,
    /// Packets delayed for reordering.
    pub reordered: u64,
    /// Packets truncated.
    pub truncated: u64,
}

/// Stateful path model.
#[derive(Clone, Debug)]
pub struct PathModel {
    config: PathConfig,
    rng: SeededRng,
    stats: PathStats,
    window_start: Option<Timestamp>,
    window_count: u32,
}

impl PathModel {
    /// Create a path model from configuration and seed.
    #[must_use]
    pub fn new(config: PathConfig, seed: u64) -> Self {
        Self {
            config,
            rng: SeededRng::new(seed),
            stats: PathStats::default(),
            window_start: None,
            window_count: 0,
        }
    }

    /// Configuration.
    #[must_use]
    pub const fn config(&self) -> &PathConfig {
        &self.config
    }

    /// Counters observed so far.
    #[must_use]
    pub const fn stats(&self) -> &PathStats {
        &self.stats
    }

    #[allow(clippy::option_if_let_else)]
    const fn check_rate_limit(&mut self, now: Timestamp) -> bool {
        const ONE_SECOND_NS: u64 = 1_000_000_000;
        if self.config.max_qps == 0 {
            return false;
        }
        let reset = match self.window_start {
            Some(start) => now.saturating_since(start) >= ONE_SECOND_NS,
            None => true,
        };
        if reset {
            self.window_start = Some(now);
            self.window_count = 0;
        }
        if self.window_count >= self.config.max_qps {
            true
        } else {
            self.window_count = self.window_count.saturating_add(1);
            false
        }
    }

    /// Submit one packet and get its deterministic path decision.
    pub fn send(&mut self, direction: Direction, now: Timestamp, len: usize) -> PathDecision {
        self.stats.sent = self.stats.sent.saturating_add(1);
        let max_payload = self.config.max_payload;
        if max_payload > 0 && len > max_payload {
            self.stats.dropped_too_large = self.stats.dropped_too_large.saturating_add(1);
            return PathDecision::Drop(DropReason::TooLarge);
        }
        if self.check_rate_limit(now) {
            self.stats.dropped_rate_limit = self.stats.dropped_rate_limit.saturating_add(1);
            return PathDecision::Drop(DropReason::RateLimit);
        }
        let loss_ppm = match direction {
            Direction::Up => self.config.loss_up_ppm,
            Direction::Down => self.config.loss_down_ppm,
        };
        if self.rng.chance_ppm(loss_ppm) {
            self.stats.dropped_loss = self.stats.dropped_loss.saturating_add(1);
            return PathDecision::Drop(DropReason::Loss);
        }

        let jitter = if self.config.jitter_ns == 0 {
            0
        } else {
            self.rng.range_u64(self.config.jitter_ns.saturating_add(1))
        };
        let base = self.config.delay_ns.saturating_add(jitter);
        let mut at = now.checked_add(base).unwrap_or(Timestamp::new(u64::MAX));
        if self.rng.chance_ppm(self.config.reorder_ppm) {
            self.stats.reordered = self.stats.reordered.saturating_add(1);
            at = at
                .checked_add(self.config.reorder_extra_ns)
                .unwrap_or(Timestamp::new(u64::MAX));
        }
        let duplicate_at = if self.rng.chance_ppm(self.config.duplicate_ppm) {
            self.stats.duplicated = self.stats.duplicated.saturating_add(1);
            Some(
                at.checked_add(self.config.duplicate_delay_ns)
                    .unwrap_or(Timestamp::new(u64::MAX)),
            )
        } else {
            None
        };
        let delivered_len = match self.config.truncate_to {
            Some(limit) if len > limit => {
                self.stats.truncated = self.stats.truncated.saturating_add(1);
                limit
            }
            _ => len,
        };
        self.stats.delivered = self
            .stats
            .delivered
            .saturating_add(if duplicate_at.is_some() { 2 } else { 1 });
        PathDecision::Deliver {
            at,
            duplicate_at,
            delivered_len,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Direction, DropReason, PathConfig, PathDecision, PathModel};
    use leas_net::contract::Timestamp;

    #[test]
    fn loss_and_drop_reasons_are_deterministic_and_directional() {
        let config = PathConfig {
            loss_up_ppm: 1_000_000,
            loss_down_ppm: 0,
            ..PathConfig::default()
        };
        let mut left = PathModel::new(config, 9);
        let mut right = PathModel::new(config, 9);
        let start = Timestamp::new(10);
        assert_eq!(
            left.send(Direction::Up, start, 1),
            PathDecision::Drop(DropReason::Loss)
        );
        assert_eq!(
            right.send(Direction::Up, start, 1),
            PathDecision::Drop(DropReason::Loss)
        );
        assert!(matches!(
            left.send(Direction::Down, start, 1),
            PathDecision::Deliver { .. }
        ));
        assert_eq!(left.stats().dropped_loss, 1);
        assert_eq!(left.stats().delivered, 1);
    }

    #[test]
    fn delay_duplicate_reorder_truncate_and_rate_limit_bounds() {
        let config = PathConfig {
            delay_ns: 10,
            duplicate_ppm: 1_000_000,
            duplicate_delay_ns: 5,
            reorder_ppm: 1_000_000,
            reorder_extra_ns: 7,
            max_qps: 1,
            max_payload: 20,
            truncate_to: Some(4),
            ..PathConfig::default()
        };
        let mut model = PathModel::new(config, 1);
        let now = Timestamp::new(100);
        assert_eq!(
            model.send(Direction::Up, now, 21),
            PathDecision::Drop(DropReason::TooLarge)
        );
        let decision = model.send(Direction::Up, now, 10);
        assert_eq!(
            decision,
            PathDecision::Deliver {
                at: Timestamp::new(117),
                duplicate_at: Some(Timestamp::new(122)),
                delivered_len: 4,
            }
        );
        assert_eq!(model.stats().duplicated, 1);
        assert_eq!(model.stats().delivered, 2);
        assert_eq!(model.stats().reordered, 1);
        assert_eq!(model.stats().truncated, 1);
        assert_eq!(
            model.send(Direction::Up, now, 10),
            PathDecision::Drop(DropReason::RateLimit)
        );
        assert!(matches!(
            model.send(Direction::Up, Timestamp::new(100 + 1_000_000_000), 10),
            PathDecision::Deliver { .. }
        ));
        assert_eq!(model.stats().dropped_rate_limit, 1);
        assert_eq!(model.stats().dropped_too_large, 1);
    }

    #[test]
    fn jitter_is_stable_for_same_seed() {
        let config = PathConfig {
            delay_ns: 10,
            jitter_ns: 100,
            ..PathConfig::default()
        };
        let mut left = PathModel::new(config, 77);
        let mut right = PathModel::new(config, 77);
        for _ in 0..32 {
            assert_eq!(
                left.send(Direction::Up, Timestamp::ZERO, 1),
                right.send(Direction::Up, Timestamp::ZERO, 1)
            );
        }
    }
}
