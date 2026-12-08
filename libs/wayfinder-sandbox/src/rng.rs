//! A seeded, portable random stream.
//!
//! SplitMix64 rather than a crate: it is a dozen lines, needs nothing from the
//! platform, and gives the same sequence on every target for a seed, which is
//! the whole requirement (design 42 §3.2). Its statistical quality is far past
//! what fading draws and delivery coin-flips need.

/// A SplitMix64 generator.
pub(crate) struct Rng {
    state: u64,
}

impl Rng {
    /// A stream for `seed`.
    pub(crate) fn new(seed: u64) -> Self {
        let _ = seed;
        todo!()
    }

    /// The next 64 random bits.
    pub(crate) fn next_u64(&mut self) -> u64 {
        let _ = self.state;
        todo!()
    }

    /// Uniform in `[0, 1)`, with 53 bits of precision.
    pub(crate) fn uniform(&mut self) -> f64 {
        todo!()
    }

    /// A standard normal draw (Box–Muller, through `libm`).
    pub(crate) fn gauss(&mut self) -> f64 {
        todo!()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_reproduces_its_stream() {
        let mut a = Rng::new(7);
        let mut b = Rng::new(7);
        for _ in 0..100 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        assert_ne!(Rng::new(7).next_u64(), Rng::new(8).next_u64());
    }

    #[test]
    fn splitmix64_reference_values() {
        // The published SplitMix64 sequence for seed 0, so a port to another
        // engine can check it reproduces this one.
        let mut r = Rng::new(0);
        assert_eq!(r.next_u64(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(r.next_u64(), 0x6e78_9e6a_a1b9_65f4);
    }

    #[test]
    fn uniform_stays_in_range_and_gauss_is_centred() {
        let mut r = Rng::new(3);
        let mut sum = 0.0;
        let mut sq = 0.0;
        let n = 20_000;
        for _ in 0..n {
            let u = r.uniform();
            assert!((0.0..1.0).contains(&u));
            let g = r.gauss();
            assert!(g.is_finite());
            sum += g;
            sq += g * g;
        }
        let mean = sum / f64::from(n);
        let var = sq / f64::from(n) - mean * mean;
        assert!(mean.abs() < 0.05, "mean {mean}");
        assert!((var - 1.0).abs() < 0.05, "variance {var}");
    }
}
