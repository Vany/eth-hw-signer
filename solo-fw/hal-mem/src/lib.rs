//! `hal-mem`: in-memory implementations of the `hal` traits for the
//! host tests.
//!
//! [`MemFlash`] is a byte-array word/page flash (128-bit words, 0xFF
//! erased, configurable pages; default two 8 KiB pages, an
//! alternating pair) carrying the fault models the tests use:
//! the fuse (one record append = one write), the write fault,
//! the torn program (arbitrary seeded bytes) with the
//! "prefix programmed, rest 0xFF" fixture, the erase cut, and the
//! read fault (`EccNmi`, never erased).
//! [`SimClock`] is the sim's physics: true time, an oscillator rate error,
//! USB suspend. [`SimRng`] is a deterministic stand-in for the TRNG.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod clock;
pub mod flash;
pub mod rng;

pub use clock::SimClock;
pub use flash::{MemFlash, Tear, WriteFault};
pub use rng::SimRng;
