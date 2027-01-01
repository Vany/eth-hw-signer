//! Host tests for the pure modules of `solo/fw`, included by `#[path]`: none of the three uses anything of the chip.
// The crate exists for its tests: outside them nothing uses the modules.
#![allow(dead_code)]
#[path = "../../src/frame.rs"]
pub mod frame;
#[path = "../../src/info.rs"]
pub mod info;
#[path = "../../src/test_parts.rs"]
pub mod test_parts;
