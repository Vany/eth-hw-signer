//! The traits between the parts. An implementer documents nothing here again.
use crate::records::*;
use crate::*;

/// The board's rollback counter (§6.6): outside the flash, nothing can lower or set it.
pub trait Anchor {
    fn read(&self) -> u32;
    /// One step up, then what the counter reads. Not called at `u32::MAX`.
    fn bump(&mut self) -> u32;
}

/// Four registers that live and die with the counter (§6.5): written whole, no wear, all 0 after a loss of the backup
/// domain. What the numbers mean is the store's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Register {
    Next,
    Last,
    Segments,
    Cuts,
}
pub trait Retained {
    fn get(&self, register: Register) -> u32;
    fn set(&mut self, register: Register, value: u32);
}

/// Uptime from the crystal (P-CLK): stops when the crystal fails, starts at 0 with the board.
pub trait Tick {
    fn now_ms(&self) -> u64;
}

pub trait Entropy {
    /// 256 fresh random bits, or `None` when the source reports a fault.
    fn random32(&mut self) -> Option<[u8; 32]>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freeze {
    /// The counter is below `O` with records present, or more than one step below the newest record.
    CounterLost,
    /// The newest record is older than the counter says.
    OldStore,
    /// Nothing written, though the counter has run.
    StoreMissing,
    /// A head is missing, older or newer than the manifest says.
    Heads,
    /// The board record, the identity record or the newest manifest can't be read.
    Damage,
    /// A bump did not raise the counter by exactly one.
    CounterFault,
    /// The board runs at another RDP level than it was provisioned at (§4).
    Level,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoardState {
    AwaitProvisioning,
    Ready,
    /// Refuses every commit; only a wipe ends it.
    Frozen(Freeze),
    /// Not recoverable in the field (§6.6): no wipe can be verified, because the identity record can't be read.
    Factory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitError {
    /// The board's state doesn't allow this write.
    State(BoardState),
    /// The counter is at its end of life (`ANCHOR_END`).
    CounterWorn,
    /// The write needs a segment that is not erased yet, or a cut wait is still running: retry later.
    RetryLater,
    /// The flash failed twice; nothing was bumped, so nothing happened.
    Flash,
    /// The value breaks a rule of the record itself: a slot outside `0..K_MAX`, empty or taken, a damaged key, a blob too
    /// long, a change of phase the call doesn't make, `fee` or `fee_at` against their rule, an in-flight entry
    /// that doesn't follow from the stored one (`entry_ok`), `Active` with `F` anomalies past the base, or what
    /// `commit_new_key` lists.
    Value,
}

/// Durable state. `Ok` means: written, read back equal, manifest written, counter bumped and read back (§6.6).
pub trait Store {
    fn state(&self) -> BoardState;
    /// `Some` whenever the record reads, on a frozen board too: a wipe is verified with it.
    fn identity(&self) -> Option<&Identity>;
    /// Copies the identity's key material into `out`, returns its length.
    fn identity_blob(&self, out: &mut [u8; IDENTITY_BLOB_MAX]) -> Option<usize>;
    fn board(&self) -> Option<&BoardRecord>;
    /// `None` only for an empty slot, or a damaged item (then `key` says `FrozenDamage`).
    fn item(&self, key: KeyId) -> Option<&KeyItem>;
    /// `None` only for an empty slot. A key whose record or item can't be read has `phase = FrozenDamage`; its other
    /// fields then mean nothing, and no commit but `release` is made for it (`Value`).
    fn key(&self, key: KeyId) -> Option<&KeyRecord>;
    /// Returns the record as read back from the flash; use that, not the value passed in. `Value` if it enters
    /// or leaves `Cold`: a cold copy is started by `commit_start` only.
    fn commit_key(&mut self, key: KeyId, record: &KeyRecord) -> Result<KeyRecord, CommitError>;
    /// Item, first record and tombstone (§5.3) of a new key in an empty slot, in one commit. `Value` when the public key
    /// has a tombstone, or when `K_TOMB` tombstones exist. `ceiling` becomes the slot's entry in the board record's
    /// `ceilings`, whatever stood there (0 for a cold copy); in `commit_start` too.
    fn commit_new_key(&mut self, key: KeyId, item: &KeyItem, record: &KeyRecord, ceiling: u64) -> Result<(), CommitError>;
    /// A cold copy starts (§5.3): its record goes from `Cold` to `Active`, and its tombstone gets a new `s_in`, in one
    /// commit; its `next_leaf` is the item's `lo`, whatever `record` says, or the tombstone's if `lo < it <= hi` (this board
    /// signed in that range before; at `hi` every leaf is used: `Value`), and its marks are the maximum of `record`'s, the
    /// stored ones and the tombstone's. The item stays. `Value` for any other stored or new phase. Returns the record as
    /// read back.
    fn commit_start(&mut self, key: KeyId, record: &KeyRecord, ceiling: u64) -> Result<KeyRecord, CommitError>;
    /// Empties a key's slot, in any phase: which ones an admin may release is the caller's rule. The key is named by its
    /// hash (as in `Tombstone`), the slot is the one its tombstone names, so this works when nothing in the slot reads.
    /// The slot's ceiling becomes 0. The key's tombstone stays without its slot, its floors brought up to date in the same
    /// commit. `Value` for a hash that has no tombstone or whose tombstone names no slot.
    fn release(&mut self, pubkey_hash: &[u8; 32]) -> Result<(), CommitError>;
    /// The stored tombstones stay whatever the caller passes. `Value` if a slot's ceiling would fall.
    fn commit_board(&mut self, record: &BoardRecord) -> Result<(), CommitError>;
    /// First write of a fresh or wiped board (§6.6 Provisioning). The tombstones are the finished wipe's and the
    /// ceilings 0, whatever the caller passes.
    fn provision(&mut self, identity: &Identity, blob: &[u8], board: &BoardRecord) -> Result<(), CommitError>;
    /// The one write a frozen board makes (§6.6); a ready board may be wiped too. Every held key's floors go into its
    /// tombstone, as far as they can still be read. `next_admin`: who may provision next.
    fn wipe(&mut self, next_admin: &[u8; 32]) -> Result<(), CommitError>;
    /// The admin named by a finished wipe; `None` on a fresh board.
    fn next_admin(&self) -> Option<[u8; 32]>;
    /// Records board time for pacing and the 600 s clear of `Cuts`; no erase, no flash.
    fn clock(&mut self, now_ms: u64);
    /// Call from the idle loop: `clock`, then repeats a pending erase when it is due (§6.5).
    fn idle(&mut self, now_ms: u64);
    /// `Cuts` and the wait still left, ms, for `INFO`.
    fn pacing(&self) -> (u32, u64);
    /// A `commit_key` found no erased segment, and since then none was erased and no commit found room: the next would
    /// answer `RetryLater` too.
    fn starved(&self) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Secret {
    Seed,
    Prf,
    Vrf,
}

/// Seals and unseals key secrets (P-SEAL).
pub trait Vault {
    /// Unseals one secret, gives it to `f`, wipes it. `false`: it didn't unseal, `f` was not called.
    fn open(&self, item: &KeyItem, which: Secret, f: &mut dyn FnMut(&[u8; 32])) -> bool;
    fn seal(&mut self, which: Secret, pubkey: &PublicKey, generation: u32, plain: &[u8; 32]) -> Option<SealedSecret>;
}

/// The leanXMSS steps of one signature. Same bytes as upstream `lean_xmss`; no state, no policy.
pub trait Lean {
    /// The root reached from `leaf` at index `e`.
    fn climb(&self, p: &Node, e: u32, leaf: &Node, path: &[Node; H]) -> Node;
    /// The first randomizer, computed on two separate code paths. `None` if they differ.
    fn r0(&self, prf: &[u8; 32], p: &Node, m: &Message, e: u32) -> Option<Node>;
    /// The 80 digits for `R = R0 + c`, or `None` if they don't sum to 160.
    fn digits(&self, pk: &PublicKey, e: u32, m: &Message, r0: &Node, c: u32) -> Option<[u8; V]>;
    /// The same on a second code path.
    fn digits_again(&self, pk: &PublicKey, e: u32, m: &Message, r0: &Node, c: u32) -> Option<[u8; V]>;
    /// `P` of `keygen(seed, b)`.
    fn param(&self, seed: &[u8; 32], b: u8) -> Node;
    /// `SK.prf` of `keygen(seed, b)`.
    fn prf(&self, seed: &[u8; 32], b: u8) -> [u8; 32];
    /// Opens the chains of leaf `e` at `digits`; wipes the chain starts.
    fn open(&self, seed: &[u8; 32], p: &Node, e: u32, digits: &[u8; V], values: &mut [Node; V]);
    /// The leaf hash the completed chains give.
    fn leaf(&self, p: &Node, e: u32, digits: &[u8; V], values: &[Node; V]) -> Node;
    /// The leaf hash of `e` from the seed alone (import check, §5.2).
    fn leaf_from_seed(&self, seed: &[u8; 32], p: &Node, e: u32) -> Node;
    /// XORs `KS(computed) ^ KS(sealed)` over the signature (§7.4): no change when the roots are equal.
    fn mask(&self, computed: &Node, sealed: &Node, signature: &mut [u8; SIG_LEN]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DutyKind {
    Attestation = 0,
    Block = 1,
    ProposerPreferences = 2,
    PayloadAttestation = 3,
    PayloadEnvelope = 4,
}

/// What the duty rules look at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    Attestation { source: u64, target: u64 },
    Block { slot: u64 },
    ProposerPreferences { slot: u64, fee_recipient: [u8; 20] },
    PayloadAttestation { slot: u64 },
    PayloadEnvelope { slot: u64, fee_recipient: [u8; 20] },
}

/// A parsed request. `epoch` is the message's epoch: the fork, the domain and the ceiling go by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Duty<'a> {
    pub kind: DutyKind,
    pub claim: Claim,
    pub epoch: u64,
    /// The request body, already checked for length and form.
    pub body: &'a [u8],
}

/// From a request body to the message the board signs (§5.1, §7.1, §8).
pub trait Duties {
    /// Strict parse. Refuses an unknown kind, a wrong length, a non-canonical value, a slot outside the schedule,
    /// an epoch before the `pq` entry, or a schedule without a `pq` entry.
    fn parse<'a>(&self, kind: u8, body: &'a [u8], schedule: &Schedule) -> Result<Duty<'a>, Refusal>;
    /// The block slot's reveal, from the VRF seed and the 22 upper nodes in the body. `false`: it doesn't lead to
    /// `vrf_root`; `out` is then all zero.
    fn reveal(&self, seed: &[u8; 32], duty: &Duty, vrf_root: &VrfValue, out: &mut VrfProof) -> bool;
    /// The padded signing root. `reveal` is `Some` exactly for a block.
    fn message(&self, duty: &Duty, reveal: Option<&VrfProof>, network: &Network, schedule: &Schedule) -> Message;
    /// `E_min` of §5.1, ms.
    fn e_min_ms(&self, schedule: &Schedule) -> u64;
    /// Whether `next` is `now` plus one legal change (§5.1): one entry appended.
    fn schedule_step_ok(&self, now: &Schedule, next: &Schedule) -> bool;
    /// Whether this can be a board's first schedule: a genesis entry at epoch 0, then legal steps.
    fn schedule_ok(&self, schedule: &Schedule) -> bool;
    /// SHAKE256, first 32 bytes, over the first `n` entries (§5.1), each as the 21 bytes of `wire::write_fork`, genesis first.
    fn schedule_hash(&self, schedule: &Schedule, n: usize) -> [u8; 32];
    /// The block message an envelope duty names: the `M` a block with this header gets. `None` for another kind.
    /// The all-zero message of a malformed duty may be returned; the signer refuses it.
    fn envelope_block_message(&self, duty: &Duty, network: &Network, schedule: &Schedule) -> Option<Message>;
    /// The PoP message: `keccak256(DOMAIN | chain_id as 32 bytes | bls | P | root)`, then 8 zero bytes (§5.4).
    fn pop_message(&self, chain_id: u64, bls: &[u8; 48], pubkey: &PublicKey) -> Message;
    /// ERC-8570 `occasional_leaf`: the first unused leaf of `[0, OCCASIONAL_COUNT)` from SHA-256 of `m`.
    fn occasional_leaf(&self, m: &Message, history: &[u32]) -> Option<u32>;
    /// Whether `at_s` (unix seconds) is before the `pq` entry's start (§5.1); true if the schedule has none.
    fn before_pq(&self, at_s: u64, network: &Network, schedule: &Schedule) -> bool;
}

/// Checks an admin authorization (§5.1). The test image's checker accepts an empty one and says so on INFO.
pub trait AdminCheck {
    fn verify(&self, admin_hash: &[u8; 32], signed: &[u8], authorization: &[u8]) -> bool;
}
