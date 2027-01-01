//! Deterministic stand-in for the device TRNG: nonces are
//! `sha256("fw-trng" | seed | counter)`. Seeded per device identity (as
//! a board's TRNG), so a run is reproducible and a replacement device draws
//! a different stream.

use hal::Rng;
use sha2::{Digest, Sha256};

pub struct SimRng {
    seed: [u8; 32],
    ctr: u64,
}

impl SimRng {
    /// `seed`: per-device bytes (the sim: the identity public key).
    pub fn new(seed: [u8; 32]) -> Self {
        SimRng { seed, ctr: 0 }
    }
}

impl Rng for SimRng {
    fn gen(&mut self) -> [u8; 32] {
        self.ctr += 1;
        let mut h = Sha256::new();
        h.update(b"fw-trng");
        h.update(self.seed);
        h.update(self.ctr.to_le_bytes());
        h.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_device_distinct() {
        let a = SimRng::new([1; 32]);
        let b = SimRng::new([2; 32]);
        let f = |mut r: SimRng| [r.gen(), r.gen(), r.gen()];
        assert_eq!(f(a), f(SimRng::new([1; 32])));
        assert_ne!(f(SimRng::new([1; 32])), f(b));
    }
}
