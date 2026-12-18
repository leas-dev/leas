//! Deterministic seeded PRNG local to Lab (no external dependency).

/// `SplitMix64` generator with stable output across platforms.
#[derive(Clone, Copy, Debug)]
pub struct SeededRng {
    state: u64,
}

impl SeededRng {
    /// Create a generator from a seed.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Return the next 64-bit value.
    pub const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        value ^ (value >> 31)
    }

    /// Return the next 32-bit value.
    pub fn next_u32(&mut self) -> u32 {
        let value = self.next_u64();
        u32::try_from(value >> 32).unwrap_or(0)
    }

    /// Return a uniform value in `0..upper` (or 0 when `upper == 0`).
    pub const fn range_u64(&mut self, upper: u64) -> u64 {
        if upper == 0 {
            0
        } else {
            self.next_u64() % upper
        }
    }

    /// Return true with probability `ppm / 1_000_000`.
    pub fn chance_ppm(&mut self, ppm: u32) -> bool {
        if ppm == 0 {
            false
        } else if ppm >= 1_000_000 {
            true
        } else {
            let draw = self.range_u64(1_000_000);
            draw < u64::from(ppm)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SeededRng;

    #[test]
    fn same_seed_yields_identical_sequence() {
        let mut left = SeededRng::new(42);
        let mut right = SeededRng::new(42);
        let mut other = SeededRng::new(43);
        let left_values = (0..8).map(|_| left.next_u64()).collect::<Vec<_>>();
        let right_values = (0..8).map(|_| right.next_u64()).collect::<Vec<_>>();
        assert_eq!(left_values, right_values);
        assert_ne!(left_values[0], other.next_u64());
        assert!(!left.chance_ppm(0));
        assert!(left.chance_ppm(1_000_000));
        assert!((0..100).all(|_| left.range_u64(0) == 0));
    }
}
