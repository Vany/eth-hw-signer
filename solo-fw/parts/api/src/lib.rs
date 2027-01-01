//! What the SOLO crates share: constants, durable records, the traits between the parts, and the USB wire.
//! One definition each; no part redefines anything here. Section numbers (§) are the SOLO design's.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod records;
pub mod seams;
pub mod wire;

/// Bytes of a hash value of the scheme.
pub const N: usize = 20;
/// Tree height: a path always has 32 nodes, for a pruned key too.
pub const H: usize = 32;
/// Chains per signature.
pub const V: usize = 80;
/// `BE32(e) | R | 80 chain values | 32 path nodes`.
pub const SIG_LEN: usize = 2264;
/// First duty leaf (SOLO §5.3; the start of `GENERAL` in ERC-8570 at `25b16f9b`).
pub const GENERAL_START: u32 = 1 << 20;
/// Occasional leaves `[0, OCCASIONAL_COUNT)` (ERC-8570 at `db00ad6e`). From here up to 2^15 lie its `DEDICATED` leaves,
/// which a PoP must not take.
pub const OCCASIONAL_COUNT: u32 = (1 << 15) - (1 << 10);
/// Trials one `POP` does (§7.2, one request's share).
pub const SLICE: u32 = 4096;
/// Host counters are below this (§7.3).
pub const Q: u32 = 1 << 21;
/// Bucket refill per epoch and depth (§6.4). Product constants, never per key.
pub const RHO: u32 = 3;
pub const D: u32 = 35;
/// Anomalies past the base that freeze a key (§7.4).
pub const F: u32 = 4;
/// Ten keys of its own and ten cold copies of a partner board's; after the partner's death all are active.
pub const K_MAX: usize = 20;
pub const K_TOMB: usize = 64;
/// Provisioning brings the counter to at least this (§6.6).
pub const O: u32 = 2;
/// At and above this counter value only a handover and `release` commit (§6.6).
pub const ANCHOR_END: u32 = u32::MAX - 0xFFFF;
/// Fork-schedule entries the board record holds.
pub const MAX_FORKS: usize = 16;
/// Shortest epoch the board accepts, ms (§5.1).
pub const E_FLOOR_MS: u64 = 96_000;
pub const B_MIN: u8 = 21;
pub const B_MAX: u8 = 32;

/// A board below RDP 2 never takes a key of this network (§4).
pub const MAINNET_GENESIS_VALIDATORS_ROOT: [u8; 32] = [
    0x4b, 0x36, 0x3d, 0xb9, 0x4e, 0x28, 0x61, 0x20, 0xd7, 0x6e, 0xb9, 0x05, 0x34, 0x0f, 0xdd, 0x4e, 0x54, 0xbf, 0xe9,
    0xf0, 0x6b, 0xf3, 0x3f, 0xf6, 0xcf, 0x5a, 0xd2, 0x7f, 0x51, 0x1b, 0xfe, 0x95,
];

pub type Node = [u8; N];
/// The padded signing root: 32 bytes, then 8 zero bytes.
pub type Message = [u8; 40];
pub type VrfValue = [u8; 40];
/// The slot's secret, then its leaf's 32 siblings, bottom up.
pub type VrfProof = [VrfValue; 33];
/// Slot of a key on the board, `0..K_MAX`.
pub type KeyId = u8;

/// `P | root`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub p: Node,
    pub root: Node,
}

/// Why the board says no. The number is the wire status; the class tells the host what to do (§7.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Refusal {
    // The request itself is wrong; nothing changed.
    BadFrame = 1,
    BadRequest = 2,
    UnknownKey = 3,
    /// Leaf hash and path don't lead to the sealed root at the leaf the board assigns: read `next_leaf` and ask again.
    WrongPath = 4,
    /// No open entry for this leaf, or its R0 was never committed.
    NoOpenEntry = 5,
    /// Finish named another message than Begin; the entry stays open (§7.3).
    WrongMessage = 6,
    CounterTooBig = 7,
    /// The digits of this counter don't sum: counted as an anomaly.
    BadCounter = 8,
    /// The entry stands, but the board restarted and lost the path or the reveal: send the same Begin again.
    BeginAgain = 9,
    /// The block's 22 upper nodes don't lead to the sealed VRF root.
    WrongReveal = 10,
    // Never retry.
    Slashable = 16,
    AboveCeiling = 17,
    BeforeFork = 18,
    UnknownDuty = 19,
    /// An import for mainnet into a board below RDP 2.
    WrongNetwork = 20,
    /// The key has no leaf left.
    LeavesUsedUp = 21,
    /// A proposer preference or a payload envelope whose fee recipient isn't the one the admin set for this key, or
    /// none is set (§7.1).
    WrongFee = 22,
    /// The envelope isn't for the block this key signed last, or that block has another one (§7.1).
    WrongBlock = 23,
    // Locked: a person must act.
    NotProvisioned = 32,
    BoardFrozen = 33,
    KeyFrozen = 34,
    KeyInactive = 35,
    CounterWorn = 36,
    // Retry later.
    NoToken = 48,
    Busy = 49,
    // The board could not do its own work; nothing left it.
    CommitFailed = 64,
    SelfCheckFailed = 65,
    VaultFailed = 66,
    // Admin acts.
    BadNonce = 80,
    BadAuthorization = 81,
    ActRefused = 82,
    /// Signed earlier than the last order whose nonce the board consumed since its start (§5.1, the time rule). The
    /// nonce stays. Only an arrival that hasn't ended is signed again (§10.1); the refusal proves nothing.
    OldOrder = 83,
}
