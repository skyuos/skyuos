//! Tiny deterministic PRNG (`SplitMix64`) for crash simulation and fuzzing.

/// Deterministic 64-bit pseudorandom number generator based on `SplitMix64`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeededRng {
    state: u64,
}

impl SeededRng {
    /// Creates a new generator initialized with `seed`.
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Generates the next pseudorandom `u64` value.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Generates a pseudorandom boolean using the most significant bit.
    #[inline]
    pub fn next_bool(&mut self) -> bool {
        (self.next_u64() >> 63) != 0
    }

    /// Generates a uniformly distributed `usize` in `0..upper`.
    ///
    /// # Panics
    ///
    /// Panics if `upper == 0`.
    pub fn gen_range_usize(&mut self, upper: usize) -> usize {
        assert!(upper > 0, "gen_range_usize upper bound must be > 0");
        let bound = upper as u64;
        // Exact rejection threshold: (2^64) mod bound.
        let threshold = bound.wrapping_neg() % bound;
        loop {
            let value = self.next_u64();
            if value >= threshold {
                return (value % bound) as usize;
            }
        }
    }

    /// Performs an in-place Fisher-Yates shuffle on `slice`.
    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.gen_range_usize(i + 1);
            slice.swap(i, j);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_for_same_seed_and_varies_across_seeds() {
        let mut a = SeededRng::new(0x1234_5678_9ABC_DEF0);
        let mut b = SeededRng::new(0x1234_5678_9ABC_DEF0);
        let mut c = SeededRng::new(0x1234_5678_9ABC_DEF1);

        let seq_a: Vec<u64> = (0..16).map(|_| a.next_u64()).collect();
        let seq_b: Vec<u64> = (0..16).map(|_| b.next_u64()).collect();
        let seq_c: Vec<u64> = (0..16).map(|_| c.next_u64()).collect();

        assert_eq!(seq_a, seq_b);
        assert_ne!(seq_a, seq_c);
    }

    #[test]
    fn range_and_bool_and_shuffle_behave() {
        let mut rng = SeededRng::new(42);
        let mut trues = 0usize;
        for _ in 0..256 {
            if rng.next_bool() {
                trues += 1;
            }
            assert_eq!(rng.gen_range_usize(1), 0);
            let v = rng.gen_range_usize(7);
            assert!(v < 7);
        }
        assert!(trues > 64 && trues < 192);

        let mut items: Vec<usize> = (0..16).collect();
        let mut rng_a = SeededRng::new(99);
        rng_a.shuffle(&mut items);
        let mut sorted = items.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..16).collect::<Vec<_>>());
        assert_ne!(items, (0..16).collect::<Vec<_>>());
    }

    #[test]
    #[should_panic(expected = "upper bound must be > 0")]
    fn gen_range_zero_panics() {
        let mut rng = SeededRng::new(1);
        let _ = rng.gen_range_usize(0);
    }
}
