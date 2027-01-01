//! The device TRNG: fresh nonces for time requests (core `time_request`).

/// Read-only source of 32 random bytes.
pub trait Rng {
    /// A fresh 256-bit nonce from the TRNG.
    fn gen(&mut self) -> [u8; 32];
}
