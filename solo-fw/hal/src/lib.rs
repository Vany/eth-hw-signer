//! `hal`: the hardware seam the signer runs on.
//!
//! Three traits — [`flash::Flash`] (word/page persistent storage: read a
//! 128-bit word, program one into erased flash, erase a page, geometry),
//! [`clock::Clock`] (the 32-bit 1 kHz counter register, the firmware's only
//! time source), [`rng::Rng`] (the TRNG behind time-request nonces).
//! No type of the store appears here: record encoding, the integrity check
//! and the pick of the latest intact record belong to the store, and so does the
//! log over these pages.
//!
//! A read that came back [`flash::FlashError::EccNmi`] is a fault the
//! caller refuses on; collapsing it into "erased" is exactly the silent
//! default this seam exists to prevent. A torn program leaves
//! arbitrary bytes (hal-mem's model): the record's own integrity check —
//! not ECC — catches it.
#![no_std]
#![forbid(unsafe_code)]

pub mod clock;
pub mod flash;
pub mod rng;

pub use clock::Clock;
pub use flash::{Flash, FlashError, Geometry};
pub use rng::Rng;
