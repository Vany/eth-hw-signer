//! Random numbers from the TRNG (RM0456, RNG), read through its
//! registers with a bound on every wait: embassy's `next_u32` and
//! `fill_bytes` loop without one, and its `recover_seed_error` is never
//! called. A fault is `None`, and `None` for every later call until the board
//! restarts.

use embassy_stm32::pac::RNG;
use embassy_stm32::rng::Rng;
use solo_api::seams::Entropy;

/// The `Rng` the board gives.
pub type BoardRng = Rng<'static, embassy_stm32::peripherals::RNG>;
/// Polls of RNG_SR for one 32-bit word, at most.
const POLLS: usize = 100_000;

/// The TRNG behind `Entropy`. The board's `Rng` stays inside, so that nobody else reads it.
pub struct Trng {
    _rng: BoardRng,
    fault: bool,
    last: u32,
}

impl Trng {
    pub fn new(rng: BoardRng) -> Self {
        Trng { _rng: rng, fault: false, last: 0 }
    }

    /// One 32-bit word: an error flag, a timeout, a zero word (the manual
    /// says to discard it) or the same word as the one before is `None`.
    fn word(&mut self) -> Option<u32> {
        for _ in 0..POLLS {
            let sr = RNG.sr().read();
            if sr.cecs() || sr.secs() || sr.ceis() || sr.seis() {
                return None;
            }
            if sr.drdy() {
                let word = RNG.dr().read();
                return (word != 0 && word != self.last).then(|| {
                    self.last = word;
                    word
                });
            }
        }
        None
    }
}

impl Entropy for Trng {
    fn random32(&mut self) -> Option<[u8; 32]> {
        if self.fault {
            return None;
        }
        let mut out = [0u8; 32];
        let (chunks, _) = out.as_chunks_mut::<4>();
        for chunk in chunks {
            match self.word() {
                Some(word) => *chunk = word.to_ne_bytes(),
                None => {
                    self.fault = true;
                    return None;
                }
            }
        }
        // `last` must not keep a part of the draw: one more word, thrown away, takes its place.
        if self.word().is_none() {
            self.fault = true;
            out.fill(0);
            core::hint::black_box(&out);
            return None;
        }
        Some(out)
    }
}
