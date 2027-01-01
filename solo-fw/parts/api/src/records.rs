//! The durable board state (§6.2), as values. Bytes, CRC, `seq` and `A_rec` belong to the store.
use crate::*;

/// A key's duty floors. Every field only rises. `*_next` = last signed value + 1, 0 = nothing signed yet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Marks {
    pub block_slot_next: u64,
    pub att_target_next: u64,
    /// Last signed source; a new source is at or above it.
    pub att_source_min: u64,
    pub prefs_slot_next: u64,
    pub ptc_slot_next: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Open,
    Committed { c: u32 },
    Used,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InFlight {
    pub e: u32,
    pub m: Message,
    /// `None` between the two commits of a Begin.
    pub r0: Option<Node>,
    pub stage: Stage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Active,
    Cold,
    FrozenAnomaly,
    FrozenDamage,
    Retired,
}

/// The key record. `next_leaf`, `marks`, `anomalies` and `anomaly_base` are monotone: the store writes
/// `max(stored, new)` for each of them, whatever the caller passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    pub next_leaf: u32,
    pub marks: Marks,
    pub anomalies: u32,
    pub anomaly_base: u32,
    /// Last signed message per duty, indexed by `DutyKind as usize`. Index 4 is the payload envelope; a new block
    /// empties it in the same write (§6.2, §7.1).
    pub last_m: [Option<Message>; 5],
    pub in_flight: Option<InFlight>,
    /// Occasional leaves used, `occasional_len` of them.
    pub occasional: [u32; 4],
    pub occasional_len: u8,
    /// Tokens in units of 2^-32 token, at most `D << 32`.
    pub bucket: u64,
    pub phase: Phase,
    /// Set when a cold copy started by Recover: such a key never signs at an occasional leaf.
    pub recovered: bool,
    /// The only fee recipient this key's proposer preferences and payload envelopes may name; `None`: not set, they
    /// are refused.
    pub fee: Option<[u8; 20]>,
    /// Unix seconds when the admin signed `fee`; 0 = never. It never falls, and `fee` changes only when it rises: the
    /// store refuses anything else (`Value`), it takes no maximum here.
    pub fee_at: u64,
}

impl KeyRecord {
    /// The record of a key that has signed nothing; `lo` is the start of its leaf range (§5.3).
    pub fn new(lo: u32) -> Self {
        Self {
            next_leaf: lo,
            marks: Marks::default(),
            anomalies: 0,
            anomaly_base: 0,
            last_m: [None; 5],
            in_flight: None,
            occasional: [0; 4],
            occasional_len: 0,
            bucket: (D as u64) << 32,
            phase: Phase::Active,
            recovered: false,
            fee: None,
            fee_at: 0,
        }
    }
}

/// Whether `e` is in the stored occasional history.
fn in_history(stored: &KeyRecord, e: u32) -> bool {
    stored.occasional[..usize::from(stored.occasional_len.min(4))].contains(&e)
}

/// The new history is the stored one with `e` appended, at most 4.
fn history_appended(stored: &KeyRecord, new: &KeyRecord, e: u32) -> bool {
    let len = usize::from(stored.occasional_len);
    len < 4
        && usize::from(new.occasional_len) == len + 1
        && new.occasional[..len] == stored.occasional[..len]
        && new.occasional[len] == e
        && new.occasional[len + 1..] == stored.occasional[len + 1..]
}

/// An occasional entry: leaf below the count, no R0, `Used`; the leaf is new in the history, which grows by it;
/// `next_leaf` stays; a recovered key never takes one.
fn occasional_ok(stored: &KeyRecord, new: &KeyRecord, n: InFlight) -> bool {
    n.e < OCCASIONAL_COUNT
        && n.r0.is_none()
        && n.stage == Stage::Used
        && !in_history(stored, n.e)
        && history_appended(stored, new, n.e)
        && new.next_leaf == stored.next_leaf
        && !stored.recovered
}

/// The in-flight entry of a key's next record against its stored one (I1, one message per leaf): a new `GENERAL`
/// entry takes exactly the stored next leaf and moves it on; the one that stands keeps its leaf and message, gets
/// its R0 once and only goes forward, and the next leaf stays; an occasional entry is the one other legal step.
/// For every step `recovered` stays; for every step but the occasional one the history stays. So a leaf that went
/// wrong in RAM is never written down as the one to open.
pub fn entry_ok(stored: &KeyRecord, new: &KeyRecord) -> bool {
    if new.recovered != stored.recovered {
        return false;
    }
    // A new occasional leaf: history grows by it. Keeping the same occasional entry is every other step.
    if new.in_flight.is_some_and(|n| occasional_ok(stored, new, n)) {
        return true;
    }
    if new.occasional != stored.occasional || new.occasional_len != stored.occasional_len {
        return false;
    }
    match (stored.in_flight, new.in_flight) {
        (_, None) => true,
        (Some(o), Some(n)) if o.e == n.e => {
            let r0 = o.r0 == n.r0 || (o.r0.is_none() && n.stage == Stage::Open);
            let forward = match (o.stage, n.stage) {
                (Stage::Open, Stage::Committed { .. }) => n.r0.is_some(),
                (Stage::Open, _) | (_, Stage::Used) => true,
                (old, new) => old == new,
            };
            o.m == n.m && r0 && forward && new.next_leaf == stored.next_leaf
        }
        (_, Some(n)) => n.e == stored.next_leaf && n.e.checked_add(1) == Some(new.next_leaf) && n.r0.is_none() && n.stage == Stage::Open,
    }
}

/// The only leaves this copy of the key may sign duties at: `lo <= e < hi` (§5.3). Set by the admin tool at the key's
/// arrival; no two copies of a key get ranges that overlap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafRange {
    pub lo: u32,
    /// Up to 2^32, at `b` = 32.
    pub hi: u64,
}
impl LeafRange {
    /// What a board accepts: `2^20 <= lo < hi <= 2^b`.
    pub fn fits(&self, b: u8) -> bool {
        self.lo >= GENERAL_START && (self.lo as u64) < self.hi && b <= 32 && self.hi <= 1 << b
    }
    pub fn holds(&self, e: u32) -> bool {
        self.lo <= e && (e as u64) < self.hi
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    pub genesis_validators_root: [u8; 32],
    pub chain_id: u64,
    /// Unix seconds.
    pub genesis_time: u64,
}

/// One sealed secret, opaque to everything but the vault that made it.
pub type SealedSecret = [u8; 64];

/// A key's fixed part, written once at its arrival.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyItem {
    pub pubkey: PublicKey,
    pub b: u8,
    pub range: LeafRange,
    pub vrf_root: VrfValue,
    pub network: Network,
    pub sealed_seed: SealedSecret,
    pub sealed_prf: SealedSecret,
    pub sealed_vrf: SealedSecret,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForkEntry {
    pub epoch: u64,
    pub version: [u8; 4],
    pub slot_ms: u32,
    pub slots_per_epoch: u32,
    /// The entry that switches the network to leanXMSS (Izar). At most one; duties start at its epoch.
    pub pq: bool,
}

/// Entry 0 is genesis; epochs only rise; nothing is changed or removed (§5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    pub entries: [Option<ForkEntry>; MAX_FORKS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tombstone {
    /// SHAKE256 of `P | root`, first 32 bytes.
    pub pubkey_hash: [u8; 32],
    /// The store's `seq` of the commit with which the key last arrived on this board, or its cold copy started (§5.3),
    /// always above 1.
    /// 1: held before this board's last provisioning.
    pub s_in: u64,
    /// The slot the key is in, whether that slot still reads or not; `None` after its `release` and after a provisioning.
    /// At most one tombstone names a slot.
    pub slot: Option<KeyId>,
    pub next_leaf: u32,
    pub marks: Marks,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardRecord {
    /// One per key that ever arrived here, written with its arrival; the floors are brought up to date when a cold copy
    /// starts, when the key is retired or released, and when the board is wiped (§5.3). The store's own: a caller's
    /// value is ignored.
    pub tombstones: [Option<Tombstone>; K_TOMB],
    pub schedule: Schedule,
    /// By slot, the highest epoch a duty of its key may name (§7.1); 0: none, the key signs nothing. An entry never falls
    /// while the slot's key stays; an arrival writes the one it is given, and `release` sets it to 0.
    pub ceilings: [u64; K_MAX],
}
impl BoardRecord {
    /// The `s_in` of the key in this slot, 0 for an empty one: what an admin order about the key names, so that it can't
    /// reach a later key, or a later stay of the same one (§7.1).
    pub fn s_in(&self, key: KeyId) -> u64 {
        self.tombstones.iter().flatten().find(|t| t.slot == Some(key)).map_or(0, |t| t.s_in)
    }
}

/// The fixed fields of the board identity record. Its key material (admin, identity and transport keys, certificate)
/// is a byte string the store keeps verbatim beside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub board_id: [u8; 32],
    /// SHAKE256 of the admin public key, first 32 bytes.
    pub admin_hash: [u8; 32],
    /// RDP level at provisioning: 0, 1 or 2 (§4). This and the next two are set by the store, which is given the
    /// running level when it is opened; a caller's values are ignored.
    pub rdp_level: u8,
    /// Sealing generation `G` and high-water mark `A_hw` (§6.6).
    pub generation: u32,
    pub a_hw: u32,
}
/// Longest key material of an identity record.
pub const IDENTITY_BLOB_MAX: usize = 12 * 1024;
