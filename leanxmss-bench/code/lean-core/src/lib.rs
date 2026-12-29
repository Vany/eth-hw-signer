//! The board side of one leanXMSS signature, the host doing the randomizer search. A measuring firmware, not a signer.
//! The public items below are the interface the firmware (lean-u585) and the host program (lean-host) build
//! against.
#![no_std]
#![forbid(unsafe_code)]

pub mod proto;
mod signer;
pub mod xmss;

pub use signer::Signer;
pub use xmss::HASH_IMPL;

/// Flash bytes of one commit: 29 quad-words, about what a real signer would record.
pub const RECORD_LEN: usize = 464;
pub const SIG_LEN: usize = 2264;
pub const MESSAGE_LEN: usize = 40;
/// The key is pruned at `b`: leaves `0..2^B`.
pub const B: u32 = 23;
/// The first leaf this firmware signs with.
pub const FIRST_LEAF: u32 = 1 << 20;
/// The host's counter `c` stays below this.
pub const C_LIMIT: u32 = 1 << 21;

/// Public test key, never for use. Its tree is in testdata.
pub const SEED: [u8; 32] = *b"bench6 TEST key - never for use!";
/// `P | root` of [`SEED`]'s key.
pub const PUBLIC_KEY: [u8; 40] = [
    0x9f, 0xf0, 0xce, 0x56, 0x1f, 0x50, 0xb0, 0x10, 0x6a, 0xba, 0x86, 0xd6, 0x5a, 0xa6, 0xb7, 0x88,
    0x61, 0x5c, 0xc8, 0xc7, 0x51, 0xcb, 0x1f, 0x17, 0xfb, 0x0c, 0x25, 0xb0, 0x6b, 0xa0, 0xeb, 0xc7,
    0xd6, 0xc8, 0xae, 0xf5, 0xfe, 0x8b, 0xa1, 0x9e,
];

pub type Node = [u8; 20];
pub type Message = [u8; MESSAGE_LEN];

/// What the signer needs from the board.
pub trait Platform {
    /// A free-running cycle counter that wraps at 2^32.
    fn cycles(&self) -> u32;
    /// Writes one record durably and returns the bytes read back from the store. `None`: the write failed.
    fn commit(&mut self, record: &[u8; RECORD_LEN]) -> Option<[u8; RECORD_LEN]>;
}

/// Why the board gave no answer; the wire status is the number, 0 being success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Refusal {
    WrongLeaf = 1,
    WrongPath = 2,
    NoOpenEntry = 3,
    WrongMessage = 4,
    CounterTooLarge = 5,
    NotCodeword = 6,
    CommitFailed = 7,
    SelfCheckFailed = 8,
    BadFrame = 9,
    EraseFailed = 10,
}

/// Cycles of each step of a begin, in order; `total` spans them all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BeginCycles {
    pub climb: u32,
    pub commit1: u32,
    pub r0: u32,
    pub commit2: u32,
    pub total: u32,
}

/// Cycles of each step of a finish, in order; `total` spans them all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FinishCycles {
    pub check: u32,
    pub commit3: u32,
    pub recheck: u32,
    pub starts: u32,
    pub steps: u32,
    pub selfcheck: u32,
    pub total: u32,
}
