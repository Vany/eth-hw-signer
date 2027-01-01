//! The USB wire. A request is `[cmd u8][len u16 BE][payload]`, a reply `[status u8][len u16 BE][payload]`; status 0 is
//! success, anything else a [`Refusal`] number with an empty payload. Integers are big endian, except inside a duty
//! body, which is SSZ (little endian). One request at a time; the board answers each before it reads the next.
//!
//! Transport: the CDC-ACM serial port of `bsp-u585`. A frame the host left unfinished is dropped after 500 ms without a
//! byte. A length above [`MAX_PAYLOAD`] is answered `BadFrame`, then input is ignored until 500 ms pass without a byte.
//! An unknown command is read to its end and answered `BadRequest`.
//!
//! `INFO` lines every image prints: `board_id=` 64 hex digits (all zero before provisioning), `board_state=`
//! `await|ready|frozen|factory`, `freeze=` the `Freeze` name or `-`, `counter=` decimal, `last_order=` the signing time
//! of the last admin order whose nonce was consumed since the start (unix s, 0 = none; §5.1), `serial=`,
//! `build=`, and one `missing=` line for each thing this image lacks against the design. A host ignores names it
//! doesn't know. The test image has no `Receipt`, no subtree rebuild and no handover, and says so there.
//!
//! | cmd | payload | reply |
//! |---|---|---|
//! | `INFO` | - | text lines `name=value`, among them everything this image lacks against the design |
//! | `KEY_STATUS` | key u8 | [`KeyStatus`] |
//! | `KEYS` | - | [`Keys`]: the schedule with its hash, then one [`KeyEntry`] per tombstone the board has |
//! | `BEGIN` | [`Begin`] | [`Begun`], or a finished signature (kind byte first, see [`BEGUN`], [`SIGNED`]) |
//! | `FINISH` | [`Finish`] | `SIGNED`, signature 2264, reveal 1320 if the duty was a block |
//! | `NONCE` | - | 32 bytes |
//! | `ADMIN` | [`Admin`] | - |
//! | `RESET` | - | - ; then a software reset (test image only) |
//! | `POP` | key u8 | `WORKING` with `e` and `M`, or `SIGNED` with the signature |
use crate::records::{LeafRange, Marks, Schedule};
use crate::*;

pub const INFO: u8 = 1;
pub const KEY_STATUS: u8 = 2;
pub const BEGIN: u8 = 3;
pub const FINISH: u8 = 4;
pub const NONCE: u8 = 5;
pub const ADMIN: u8 = 6;
pub const RESET: u8 = 7;
pub const KEYS: u8 = 8;
pub const POP: u8 = 9;

pub const HEADER_LEN: usize = 3;
/// First byte of a `BEGIN` reply: an open entry follows.
pub const BEGUN: u8 = 0;
/// First byte of a `BEGIN` or `FINISH` reply: the signature follows.
pub const SIGNED: u8 = 1;
/// First byte of a `POP` reply while the board still searches: `e` and `M` follow.
pub const WORKING: u8 = 2;
pub const REVEAL_LEN: usize = 33 * 40;

/// Body of an attestation: SSZ `AttestationData`.
pub const ATTESTATION_BODY: usize = 128;
/// Body of a proposer preference: SSZ `ProposerPreferences`.
pub const PREFERENCES_BODY: usize = 76;
/// Body of a payload attestation: SSZ `PayloadAttestationData`.
pub const PAYLOAD_ATTESTATION_BODY: usize = 42;
/// Body of a block: slot 8 LE, proposer index 8 LE, parent root 32, old mix 32; the 32-byte roots of the body
/// fields graffiti, proposer_slashings, attester_slashings, attestations, signed_execution_payload_bid,
/// parent_execution_requests, in this order; the 22 upper siblings of the slot in the VRF tree, bottom up, 40 each;
/// then 25 nodes of 32 in §8's order.
pub const BLOCK_BODY: usize = 8 + 8 + 32 + 32 + 6 * 32 + 22 * 40 + 25 * 32;
/// Body of a payload envelope: the block header (slot 8 LE, proposer index 8 LE, parent root 32, state root 32, body
/// root 32), fee recipient 20, four nodes of the payload tree 32 each, execution requests root 32.
pub const ENVELOPE_BODY: usize = 8 + 8 + 32 + 32 + 32 + 20 + 4 * 32 + 32;

const PATH_LEN: usize = H * N;
pub const MAX_PAYLOAD: usize = ADMIN_FIXED + MAX_ACT + MAX_AUTHORIZATION;
pub const MAX_REPLY: usize = 1 + SIG_LEN + REVEAL_LEN;
/// Largest `BEGIN`: key, kind, leaf hash, path, and a block body.
const BEGIN_MAX: usize = 2 + N + PATH_LEN + BLOCK_BODY;
const _: () = assert!(BEGIN_MAX <= MAX_PAYLOAD);

/// Reads fields off the front of a payload.
pub struct Reader<'a>(pub &'a [u8]);
impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.0.len() {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }
    pub fn array<const L: usize>(&mut self) -> Option<[u8; L]> {
        self.take(L)?.try_into().ok()
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|b| b[0])
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }
    pub fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }
    pub fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// Writes fields into a buffer; `None` when it is full.
pub struct Writer<'a> {
    pub out: &'a mut [u8],
    pub len: usize,
}
impl<'a> Writer<'a> {
    pub fn new(out: &'a mut [u8]) -> Self {
        Self { out, len: 0 }
    }
    pub fn put(&mut self, bytes: &[u8]) -> Option<()> {
        self.out.get_mut(self.len..self.len + bytes.len())?.copy_from_slice(bytes);
        self.len += bytes.len();
        Some(())
    }
}

/// `key u8 | kind u8 | leaf hash 20 | path 640 | body`. The path is for the key's `next_leaf` (`KEY_STATUS`), or for the
/// open entry's leaf when the same message is sent again.
#[derive(Clone, Copy, Debug)]
pub struct Begin<'a> {
    pub key: KeyId,
    pub kind: u8,
    pub leaf: Node,
    pub path: [Node; H],
    pub body: &'a [u8],
}
impl<'a> Begin<'a> {
    pub fn read(payload: &'a [u8]) -> Option<Self> {
        let mut r = Reader(payload);
        let (key, kind, leaf) = (r.u8()?, r.u8()?, r.array()?);
        let path = path_from(r.take(PATH_LEN)?)?;
        Some(Self { key, kind, leaf, path, body: r.0 })
    }
    pub fn write(&self, w: &mut Writer) -> Option<()> {
        w.put(&[self.key, self.kind])?;
        w.put(&self.leaf)?;
        self.path.iter().try_for_each(|n| w.put(n))?;
        w.put(self.body)
    }
}

fn path_from(bytes: &[u8]) -> Option<[Node; H]> {
    let mut path = [[0; N]; H];
    for (node, chunk) in path.iter_mut().zip(bytes.chunks_exact(N)) {
        *node = chunk.try_into().ok()?;
    }
    Some(path)
}

/// After the `BEGUN` byte: `e 4 | R0 20 | M 40`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Begun {
    pub e: u32,
    pub r0: Node,
    pub m: Message,
}
impl Begun {
    pub fn read(payload: &[u8]) -> Option<Self> {
        let mut r = Reader(payload);
        let v = Self { e: r.u32()?, r0: r.array()?, m: r.array()? };
        r.end().map(|()| v)
    }
    pub fn write(&self, w: &mut Writer) -> Option<()> {
        w.put(&self.e.to_be_bytes())?;
        w.put(&self.r0)?;
        w.put(&self.m)
    }
}

/// `key u8 | e 4 | M 40 | c 3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finish {
    pub key: KeyId,
    pub e: u32,
    pub m: Message,
    pub c: u32,
}
impl Finish {
    pub fn read(payload: &[u8]) -> Option<Self> {
        let mut r = Reader(payload);
        let (key, e, m) = (r.u8()?, r.u32()?, r.array()?);
        let [a, b, c] = r.array::<3>()?;
        r.end().map(|()| Self { key, e, m, c: u32::from_be_bytes([0, a, b, c]) })
    }
    /// `None` also for a `c` that doesn't fit 3 bytes.
    pub fn write(&self, w: &mut Writer) -> Option<()> {
        let [0, c @ ..] = self.c.to_be_bytes() else { return None };
        w.put(&[self.key])?;
        w.put(&self.e.to_be_bytes())?;
        w.put(&self.m)?;
        w.put(&c)
    }
}

/// `next_leaf 4 | open 1 | open e 4 | whole tokens 4 | anomalies past the base 4 | cap refusals since start 4 |
/// phase 1 | board state 1 | five marks, 8 each | P 20 | root 20 | b 1 |
/// leaf range: lo 4, hi 8 | duty ceiling 8 | s_in 8 | fee 29 | occasional count 1 | 4 leaves 4 each`. `open` is 1
/// with an open entry, else 0 and `open e` is 0. `phase` counts `Phase` in its order from 0; `board state`: 0 awaits
/// provisioning, 1 ready, 2 frozen, 3 factory. The fee is the key's fee recipient with the time of the order that
/// last set it, a [`Fee`] (§7.1), or none. Unused occasional leaves are 0; a count above 4 doesn't parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyStatus {
    pub next_leaf: u32,
    pub open: Option<u32>,
    pub tokens: u32,
    pub anomalies: u32,
    pub cap_refusals: u32,
    pub phase: u8,
    pub board: u8,
    pub marks: Marks,
    pub pubkey: PublicKey,
    pub b: u8,
    pub range: LeafRange,
    /// Highest epoch a duty of this key may name; 0: none, it signs nothing (§7.1).
    pub ceiling: u64,
    /// The key's `s_in` on this board (§5.3), which an admin order about it names.
    pub s_in: u64,
    /// The only address the key's proposer preferences pay; `None`: it signs none (§7.1).
    pub fee: Option<Fee>,
    /// Occasional leaves used, `occasional_len` of them; unused ones 0.
    pub occasional: [u32; 4],
    pub occasional_len: u8,
}
impl KeyStatus {
    pub fn read(payload: &[u8]) -> Option<Self> {
        let mut r = Reader(payload);
        let next_leaf = r.u32()?;
        let open = match (r.u8()?, r.u32()?) {
            (0, 0) => None,
            (1, e) => Some(e),
            _ => return None,
        };
        let (tokens, anomalies, cap_refusals) = (r.u32()?, r.u32()?, r.u32()?);
        let (phase, board) = (r.u8()?, r.u8()?);
        let marks = Marks {
            block_slot_next: r.u64()?,
            att_target_next: r.u64()?,
            att_source_min: r.u64()?,
            prefs_slot_next: r.u64()?,
            ptc_slot_next: r.u64()?,
        };
        let pubkey = PublicKey { p: r.array()?, root: r.array()? };
        let b = r.u8()?;
        let range = read_range(&mut r)?;
        let (ceiling, s_in) = (r.u64()?, r.u64()?);
        let fee = read_fee(&mut r)?;
        let occasional_len = r.u8()?;
        if occasional_len > 4 {
            return None;
        }
        let occasional = [r.u32()?, r.u32()?, r.u32()?, r.u32()?];
        r.end()?;
        Some(Self { next_leaf, open, tokens, anomalies, cap_refusals, phase, board, marks, pubkey, b, range, ceiling, s_in, fee, occasional, occasional_len })
    }
    pub fn write(&self, w: &mut Writer) -> Option<()> {
        w.put(&self.next_leaf.to_be_bytes())?;
        w.put(&[self.open.is_some() as u8])?;
        for v in [self.open.unwrap_or(0), self.tokens, self.anomalies, self.cap_refusals] {
            w.put(&v.to_be_bytes())?;
        }
        w.put(&[self.phase, self.board])?;
        let m = &self.marks;
        for v in [m.block_slot_next, m.att_target_next, m.att_source_min, m.prefs_slot_next, m.ptc_slot_next] {
            w.put(&v.to_be_bytes())?;
        }
        w.put(&self.pubkey.p)?;
        w.put(&self.pubkey.root)?;
        w.put(&[self.b])?;
        write_range(&self.range, w)?;
        w.put(&self.ceiling.to_be_bytes())?;
        w.put(&self.s_in.to_be_bytes())?;
        write_fee(self.fee, w)?;
        w.put(&[self.occasional_len])?;
        self.occasional.iter().try_for_each(|e| w.put(&e.to_be_bytes()))
    }
}

/// A fee recipient and the wall time, unix seconds, of the admin order that last set it (§7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fee {
    pub address: [u8; 20],
    pub at: u64,
}

/// 29 bytes at the end of a [`KeyStatus`], and of an import act before its `cold` byte: `flag u8 | address 20 | at
/// u64 BE` for `Some`, and `0 | 28 zero bytes` for `None`. Any other flag, or a `None` with a byte that isn't zero,
/// doesn't parse.
fn read_fee(r: &mut Reader) -> Option<Option<Fee>> {
    match r.u8()? {
        1 => Some(Some(Fee { address: r.array()?, at: r.u64()? })),
        0 => r.array::<28>()?.iter().all(|b| *b == 0).then_some(None),
        _ => None,
    }
}

fn write_fee(fee: Option<Fee>, w: &mut Writer) -> Option<()> {
    match fee {
        Some(Fee { address, at }) => {
            w.put(&[1])?;
            w.put(&address)?;
            w.put(&at.to_be_bytes())
        }
        None => w.put(&[0; 29]),
    }
}

/// Bytes of one fork entry on the wire, as [`Act::AddFork`] and a [`Keys`] reply carry it.
pub const FORK_LEN: usize = 8 + 4 + 4 + 4 + 1;

/// One tombstone of a `KEYS` reply: `pubkey hash 32 | s_in 8 | slot 1 | phase 1`. `phase` counts `Phase` as
/// [`KeyStatus`] does; `0xFF` in `slot` and in `phase`: the key is in no slot. One of the two without the other
/// doesn't parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    pub pubkey_hash: [u8; 32],
    pub s_in: u64,
    pub slot: Option<KeyId>,
    pub phase: Option<u8>,
}
impl KeyEntry {
    pub const LEN: usize = 32 + 8 + 1 + 1;
    pub fn read(payload: &[u8]) -> Option<Self> {
        let mut r = Reader(payload);
        let (pubkey_hash, s_in) = (r.array()?, r.u64()?);
        let (slot, phase) = match (r.u8()?, r.u8()?) {
            (0xFF, 0xFF) => (None, None),
            (0xFF, _) | (_, 0xFF) => return None,
            (slot, phase) => (Some(slot), Some(phase)),
        };
        r.end()?;
        Some(Self { pubkey_hash, s_in, slot, phase })
    }
    pub fn write(&self, w: &mut Writer) -> Option<()> {
        w.put(&self.pubkey_hash)?;
        w.put(&self.s_in.to_be_bytes())?;
        w.put(&[self.slot.unwrap_or(0xFF), self.phase.unwrap_or(0xFF)])
    }
}

/// The `KEYS` reply: `schedule hash 32 | fork entries 1 | each entry, [`FORK_LEN`] bytes as [`Act::AddFork`] carries
/// it` (§5.1), then one [`KeyEntry`] per tombstone, in the board record's order. With [`MAX_FORKS`] entries and
/// [`K_TOMB`] tombstones it fits [`MAX_REPLY`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keys<'a> {
    pub schedule_hash: [u8; 32],
    /// The entries the reply names, from entry 0 on; the rest `None`.
    pub schedule: Schedule,
    /// The key entries, [`KeyEntry::LEN`] bytes each.
    pub entries: &'a [u8],
}
impl<'a> Keys<'a> {
    /// The entries of `schedule` that are present: `Some(n)` when exactly the first `n` are, `1 <= n <= MAX_FORKS`.
    pub fn present(schedule: &Schedule) -> Option<usize> {
        let n = schedule.entries.iter().take_while(|e| e.is_some()).count();
        (n > 0 && schedule.entries[n..].iter().all(Option::is_none)).then_some(n)
    }
    /// The hash, the count and the entries; `None` for a schedule with no entries, or with a gap.
    pub fn write_head(hash: [u8; 32], schedule: &Schedule, w: &mut Writer) -> Option<()> {
        let n = Self::present(schedule)?;
        w.put(&hash)?;
        w.put(&[n as u8])?;
        schedule.entries[..n].iter().try_for_each(|e| write_fork(e.as_ref()?, w))
    }
    pub fn read(payload: &'a [u8]) -> Option<Self> {
        let mut r = Reader(payload);
        let schedule_hash = r.array()?;
        let n = usize::from(r.u8()?);
        let mut schedule = Schedule { entries: [None; MAX_FORKS] };
        for slot in schedule.entries.get_mut(..n)? {
            *slot = Some(read_fork(&mut r)?);
        }
        let entries = r.0;
        let whole = n > 0
            && entries.len() % KeyEntry::LEN == 0
            && entries.len() <= K_TOMB * KeyEntry::LEN
            && entries.chunks_exact(KeyEntry::LEN).all(|c| KeyEntry::read(c).is_some());
        whole.then_some(Self { schedule_hash, schedule, entries })
    }
    pub fn iter(&self) -> impl Iterator<Item = KeyEntry> + '_ {
        self.entries.chunks_exact(KeyEntry::LEN).filter_map(KeyEntry::read)
    }
}

/// `KEYS` at its fullest: the head with every entry, and a tombstone for each place the board record has.
const KEYS_MAX: usize = 32 + 1 + MAX_FORKS * FORK_LEN + K_TOMB * KeyEntry::LEN;
const _: () = assert!(KEYS_MAX <= MAX_REPLY);

pub const ADMIN_VERSION: u8 = 1;
const ADMIN_FIXED: usize = 1 + 32 + 32 + 8 + 2;
pub const MAX_ACT: usize = 1024;
/// Room for an ML-DSA-65 public key and signature.
pub const MAX_AUTHORIZATION: usize = 1952 + 3309;

/// `version u8 | nonce 32 | board id 32 | signed-at 8 (unix s) | act length u16 | act | authorization`. The authorization
/// covers every byte before it.
#[derive(Clone, Copy, Debug)]
pub struct Admin<'a> {
    pub nonce: [u8; 32],
    /// All zero on a board that isn't provisioned.
    pub board_id: [u8; 32],
    pub signed_at: u64,
    pub act: Act,
    /// The bytes the authorization covers.
    pub signed: &'a [u8],
    pub authorization: &'a [u8],
}

/// One key's part of an `Extend`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extension {
    /// The key's, as `KEY_STATUS` shows it.
    pub s_in: u64,
    /// The new ceiling.
    pub epoch: u64,
}

/// First byte = the number below, then the fields in order. 5 is unused, and doesn't parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// 1: `board id 32 | admin hash 32 | fork entry 0`. No key has a ceiling yet.
    Provision { board_id: [u8; 32], admin_hash: [u8; 32], genesis: records::ForkEntry },
    /// 2, test image only: a public test key in the clear. `path`: the siblings of leaf `range.lo`, for the check of §5.2.
    /// `ceiling`: the key's first one (§7.1). `fee`: 29 bytes at the end, the key's first fee recipient and the time of
    /// the order that last set it, as a [`KeyStatus`] shows it. Then `cold`, one byte.
    ImportTestKey {
        key: KeyId,
        b: u8,
        range: LeafRange,
        pubkey: PublicKey,
        vrf_root: VrfValue,
        seed: [u8; 32],
        vrf_seed: [u8; 32],
        network: records::Network,
        path: [Node; H],
        ceiling: u64,
        fee: Option<Fee>,
        /// The copy sleeps: `ceiling` must be 0 (§5.3).
        cold: bool,
    },
    /// 3: `count u8`, then `key u8 | s_in 8 | epoch 8` that many times, the keys rising: new ceilings, one order per board
    /// (§7.1). By slot here; `None`: not in the order.
    Extend { entries: [Option<Extension>; K_MAX] },
    /// 4: one fork entry, appended, then the hash 32 of the entries before it.
    AddFork {
        entry: records::ForkEntry,
        /// The hash of all entries before this one, as this order's signer knows them (§5.1).
        before: [u8; 32],
    },
    /// 6: `key 1`.
    Unfreeze { key: KeyId },
    /// 7: `next admin hash 32`.
    Wipe { next_admin: [u8; 32] },
    /// 8: `key 1 | s_in 8 | address 20`: the key's fee recipient from now on; it counts with this order's own signing time (§7.1).
    SetFee { key: KeyId, s_in: u64, address: [u8; 20] },
    /// 9: key 1 | s_in 8 | c_max 8 | fee 29: starts the cold copy in this slot (§10.2). `c_max`: the highest ceiling ever
    /// signed for the key, for any board.
    Recover { key: KeyId, s_in: u64, c_max: u64, fee: Option<Fee> },
    /// 10: pubkey hash 32 | s_in 8: empties the key's slot, whatever its state (§6.2).
    Release { pubkey_hash: [u8; 32], s_in: u64 },
    /// 11: key 1 | s_in 8 | epoch 8: both epoch marks rise as if `epoch` had been the last source and target, and what
    /// was begun before ends (§10.1).
    Raise { key: KeyId, s_in: u64, epoch: u64 },
    /// 12: `key u8 | s_in 8 | chain_id 8 | bls 48 | leaf 20 | path 640`. The board signs the proof of possession.
    Pop { key: KeyId, s_in: u64, chain_id: u64, bls: [u8; 48], leaf: Node, path: [Node; H] },
}

fn read_range(r: &mut Reader) -> Option<LeafRange> {
    Some(LeafRange { lo: r.u32()?, hi: r.u64()? })
}

fn write_range(range: &LeafRange, w: &mut Writer) -> Option<()> {
    w.put(&range.lo.to_be_bytes())?;
    w.put(&range.hi.to_be_bytes())
}

fn read_extensions(r: &mut Reader) -> Option<[Option<Extension>; K_MAX]> {
    let mut entries = [None; K_MAX];
    let mut free = 0;
    for _ in 0..r.u8()? {
        let key = usize::from(r.u8()?);
        if key < free {
            return None;
        }
        *entries.get_mut(key)? = Some(Extension { s_in: r.u64()?, epoch: r.u64()? });
        free = key + 1;
    }
    Some(entries)
}

/// One fork entry, [`FORK_LEN`] bytes: `epoch 8 | version 4 | slot_ms 4 | slots_per_epoch 4 | pq 1`. A `pq` byte other
/// than 0 or 1 doesn't parse.
pub fn read_fork(r: &mut Reader) -> Option<records::ForkEntry> {
    let (epoch, version, slot_ms, slots_per_epoch) = (r.u64()?, r.array()?, r.u32()?, r.u32()?);
    let pq = match r.u8()? {
        0 => false,
        1 => true,
        _ => return None,
    };
    Some(records::ForkEntry { epoch, version, slot_ms, slots_per_epoch, pq })
}

pub fn write_fork(e: &records::ForkEntry, w: &mut Writer) -> Option<()> {
    w.put(&e.epoch.to_be_bytes())?;
    w.put(&e.version)?;
    w.put(&e.slot_ms.to_be_bytes())?;
    w.put(&e.slots_per_epoch.to_be_bytes())?;
    w.put(&[e.pq as u8])
}

impl Act {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        let act = match r.u8()? {
            1 => Act::Provision {
                board_id: r.array()?,
                admin_hash: r.array()?,
                genesis: read_fork(&mut r)?,
            },
            2 => Act::ImportTestKey {
                key: r.u8()?,
                b: r.u8()?,
                range: read_range(&mut r)?,
                pubkey: PublicKey { p: r.array()?, root: r.array()? },
                vrf_root: r.array()?,
                seed: r.array()?,
                vrf_seed: r.array()?,
                network: records::Network {
                    genesis_validators_root: r.array()?,
                    chain_id: r.u64()?,
                    genesis_time: r.u64()?,
                },
                path: path_from(r.take(PATH_LEN)?)?,
                ceiling: r.u64()?,
                fee: read_fee(&mut r)?,
                cold: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
            },
            3 => Act::Extend { entries: read_extensions(&mut r)? },
            4 => Act::AddFork { entry: read_fork(&mut r)?, before: r.array()? },
            6 => Act::Unfreeze { key: r.u8()? },
            7 => Act::Wipe { next_admin: r.array()? },
            8 => Act::SetFee { key: r.u8()?, s_in: r.u64()?, address: r.array()? },
            9 => Act::Recover { key: r.u8()?, s_in: r.u64()?, c_max: r.u64()?, fee: read_fee(&mut r)? },
            10 => Act::Release { pubkey_hash: r.array()?, s_in: r.u64()? },
            11 => Act::Raise { key: r.u8()?, s_in: r.u64()?, epoch: r.u64()? },
            12 => Act::Pop {
                key: r.u8()?,
                s_in: r.u64()?,
                chain_id: r.u64()?,
                bls: r.array()?,
                leaf: r.array()?,
                path: path_from(r.take(PATH_LEN)?)?,
            },
            _ => return None,
        };
        r.end().map(|()| act)
    }

    pub fn write(&self, w: &mut Writer) -> Option<()> {
        match self {
            Act::Provision { board_id, admin_hash, genesis } => {
                w.put(&[1])?;
                w.put(board_id)?;
                w.put(admin_hash)?;
                write_fork(genesis, w)
            }
            Act::ImportTestKey { key, b, range, pubkey, vrf_root, seed, vrf_seed, network, path, ceiling, fee, cold } => {
                w.put(&[2, *key, *b])?;
                write_range(range, w)?;
                w.put(&pubkey.p)?;
                w.put(&pubkey.root)?;
                w.put(vrf_root)?;
                w.put(seed)?;
                w.put(vrf_seed)?;
                w.put(&network.genesis_validators_root)?;
                w.put(&network.chain_id.to_be_bytes())?;
                w.put(&network.genesis_time.to_be_bytes())?;
                path.iter().try_for_each(|n| w.put(n))?;
                w.put(&ceiling.to_be_bytes())?;
                write_fee(*fee, w)?;
                w.put(&[u8::from(*cold)])
            }
            Act::Extend { entries } => {
                w.put(&[3, entries.iter().flatten().count() as u8])?;
                (0u8..).zip(entries).filter_map(|(key, entry)| Some((key, (*entry)?))).try_for_each(|(key, entry)| {
                    w.put(&[key])?;
                    w.put(&entry.s_in.to_be_bytes())?;
                    w.put(&entry.epoch.to_be_bytes())
                })
            }
            Act::AddFork { entry, before } => {
                w.put(&[4])?;
                write_fork(entry, w)?;
                w.put(before)
            }
            Act::Unfreeze { key } => w.put(&[6, *key]),
            Act::Wipe { next_admin } => {
                w.put(&[7])?;
                w.put(next_admin)
            }
            Act::SetFee { key, s_in, address } => {
                w.put(&[8, *key])?;
                w.put(&s_in.to_be_bytes())?;
                w.put(address)
            }
            Act::Recover { key, s_in, c_max, fee } => {
                w.put(&[9, *key])?;
                w.put(&s_in.to_be_bytes())?;
                w.put(&c_max.to_be_bytes())?;
                write_fee(*fee, w)
            }
            Act::Release { pubkey_hash, s_in } => {
                w.put(&[10])?;
                w.put(pubkey_hash)?;
                w.put(&s_in.to_be_bytes())
            }
            Act::Raise { key, s_in, epoch } => {
                w.put(&[11, *key])?;
                w.put(&s_in.to_be_bytes())?;
                w.put(&epoch.to_be_bytes())
            }
            Act::Pop { key, s_in, chain_id, bls, leaf, path } => {
                w.put(&[12, *key])?;
                w.put(&s_in.to_be_bytes())?;
                w.put(&chain_id.to_be_bytes())?;
                w.put(bls)?;
                w.put(leaf)?;
                path.iter().try_for_each(|n| w.put(n))
            }
        }
    }
}

impl<'a> Admin<'a> {
    pub fn read(payload: &'a [u8]) -> Option<Self> {
        let mut r = Reader(payload);
        if r.u8()? != ADMIN_VERSION {
            return None;
        }
        let (nonce, board_id, signed_at) = (r.array()?, r.array()?, r.u64()?);
        let act_len = u16::from_be_bytes(r.array()?) as usize;
        if act_len > MAX_ACT {
            return None;
        }
        let act = Act::read(r.take(act_len)?)?;
        let authorization = r.0;
        if authorization.len() > MAX_AUTHORIZATION {
            return None;
        }
        let signed = &payload[..payload.len() - authorization.len()];
        Some(Self { nonce, board_id, signed_at, act, signed, authorization })
    }

    /// The bytes to authorize; the authorization is appended to them.
    pub fn write_signed(nonce: &[u8; 32], board_id: &[u8; 32], signed_at: u64, act: &Act, w: &mut Writer) -> Option<()> {
        w.put(&[ADMIN_VERSION])?;
        w.put(nonce)?;
        w.put(board_id)?;
        w.put(&signed_at.to_be_bytes())?;
        let length_at = w.len;
        w.put(&[0, 0])?;
        let start = w.len;
        act.write(w)?;
        let length = u16::try_from(w.len - start).ok()?;
        w.out[length_at..start].copy_from_slice(&length.to_be_bytes());
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every message comes back equal, and one byte less or more is refused.
    fn round<T: PartialEq + core::fmt::Debug>(
        value: &T,
        write: impl Fn(&T, &mut Writer) -> Option<()>,
        read: impl Fn(&[u8]) -> Option<T>,
    ) {
        let mut buf = [0u8; MAX_ACT + 8];
        let mut w = Writer::new(&mut buf);
        write(value, &mut w).unwrap();
        let n = w.len;
        assert_eq!(read(&buf[..n]).as_ref(), Some(value));
        assert!(read(&buf[..n - 1]).is_none() && read(&buf[..n + 1]).is_none());
    }

    #[test]
    fn an_extend_names_each_key_once_in_order() {
        // Bytes written out: `s_in` before the epoch.
        let mut entries = [None; K_MAX];
        entries[4] = Some(Extension { s_in: 2, epoch: 3 });
        assert_eq!(Act::read(&[3, 1, 4, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3]), Some(Act::Extend { entries }));
        let entry = |key: u8| [&[key][..], &[7; 16]].concat();
        for (keys, good) in [(&[1u8, 2][..], true), (&[2, 1], false), (&[1, 1], false), (&[K_MAX as u8 - 1], true), (&[K_MAX as u8], false)] {
            let mut bytes = vec![3, keys.len() as u8];
            keys.iter().for_each(|k| bytes.extend(entry(*k)));
            assert_eq!(Act::read(&bytes).is_some(), good, "{keys:?}");
        }
    }

    #[test]
    fn messages_round_trip_and_are_strict() {
        let pk = PublicKey { p: [1; N], root: [2; N] };
        let range = LeafRange { lo: GENERAL_START, hi: 1 << 32 };
        let fork = records::ForkEntry { epoch: 7, version: [9, 0, 0, 1], slot_ms: 12_000, slots_per_epoch: 32, pq: true };
        round(&Begun { e: GENERAL_START, r0: [3; N], m: [4; 40] }, Begun::write, Begun::read);
        round(&Finish { key: 1, e: 5, m: [6; 40], c: Q - 1 }, Finish::write, Finish::read);
        let marks = Marks { block_slot_next: 1, att_target_next: 2, att_source_min: 3, prefs_slot_next: 4, ptc_slot_next: 5 };
        let fee = Fee { address: [0xab; 20], at: 26 };
        for open in [None, Some(8)] {
            for fee in [None, Some(fee)] {
                let s = KeyStatus { next_leaf: 9, open, tokens: 35, anomalies: 1, cap_refusals: 2, phase: 0, board: 1, marks, pubkey: pk, b: 23, range, ceiling: 24, s_in: 25, fee, occasional: [0; 4], occasional_len: 0 };
                round(&s, KeyStatus::write, KeyStatus::read);
                round(&KeyStatus { occasional: [7, 8, 0, 0], occasional_len: 2, ..s }, KeyStatus::write, KeyStatus::read);
                let mut buf = [0u8; 256];
                let mut w = Writer::new(&mut buf);
                s.write(&mut w).unwrap();
                let n = w.len;
                assert_eq!(buf[n - 62..n - 46], [0, 0, 0, 0, 0, 0, 0, 24, 0, 0, 0, 0, 0, 0, 0, 25], "the ceiling, then s_in");
                assert_eq!(buf[n - 46..n - 17], fee_tail(fee)[..], "then the fee, 29 bytes");
                assert_eq!(&buf[n - 17..n], &[0; 17], "then the occasional count and four leaves");
            }
        }
        let network = records::Network { genesis_validators_root: [5; 32], chain_id: 6, genesis_time: 7 };
        let import = |fee, cold| Act::ImportTestKey { key: 0, b: 23, range, pubkey: pk, vrf_root: [8; 40], seed: [9; 32], vrf_seed: [10; 32], network, path: [[11; N]; H], ceiling: 3, fee, cold };
        for act in [
            Act::Provision { board_id: [1; 32], admin_hash: [2; 32], genesis: fork },
            import(None, false),
            import(Some(fee), true),
            Act::Extend { entries: core::array::from_fn(|k| (k % 3 == 1).then_some(Extension { s_in: 2, epoch: 12 + k as u64 })) },
            Act::Extend { entries: [Some(Extension { s_in: 3, epoch: u64::MAX }); K_MAX] },
            Act::Extend { entries: [None; K_MAX] },
            Act::AddFork { entry: fork, before: [18; 32] },
            Act::Unfreeze { key: 2 },
            Act::Wipe { next_admin: [14; 32] },
            Act::SetFee { key: 2, s_in: 3, address: [0xcd; 20] },
            Act::Recover { key: 2, s_in: 3, c_max: 4, fee: None },
            Act::Recover { key: 0, s_in: u64::MAX, c_max: u64::MAX - 1, fee: Some(fee) },
            Act::Release { pubkey_hash: [0xee; 32], s_in: 5 },
            Act::Raise { key: 2, s_in: 3, epoch: 6 },
            Act::Pop { key: 1, s_in: 2, chain_id: 3, bls: [4; 48], leaf: [5; N], path: [[6; N]; H] },
        ] {
            round(&act, Act::write, Act::read);
            let mut buf = [0u8; MAX_PAYLOAD];
            let mut w = Writer::new(&mut buf);
            Admin::write_signed(&[15; 32], &[16; 32], 17, &act, &mut w).unwrap();
            w.put(b"auth").unwrap();
            let n = w.len;
            let a = Admin::read(&buf[..n]).unwrap();
            assert_eq!((a.act, a.signed_at, a.authorization, a.signed.len()), (act, 17, &b"auth"[..], n - 4));
        }
        // 5 was `SetForkEpoch`; it stays unused.
        assert_eq!(Act::read(&[5, 1, 0, 0, 0, 0, 0, 0, 0, 5]), None);
        // Act 12: `key | s_in | chain_id | bls | leaf | path`, 726 bytes, fields in that order.
        let mut bytes = vec![12, 1];
        bytes.extend(2u64.to_be_bytes());
        bytes.extend(3u64.to_be_bytes());
        bytes.extend([4u8; 48]);
        bytes.extend([5u8; N]);
        bytes.extend([6u8; H * N]);
        assert_eq!(bytes.len(), 726);
        assert_eq!(Act::read(&bytes), Some(Act::Pop { key: 1, s_in: 2, chain_id: 3, bls: [4; 48], leaf: [5; N], path: [[6; N]; H] }));
        let mut written = [0u8; 726];
        let n = {
            let mut w = Writer::new(&mut written);
            Act::Pop { key: 1, s_in: 2, chain_id: 3, bls: [4; 48], leaf: [5; N], path: [[6; N]; H] }.write(&mut w).unwrap();
            w.len
        };
        assert_eq!(&written[..n], bytes.as_slice());
    }

    /// `bytes` ends in the `cold` byte of an import; a `cold` byte other than 0 or 1 doesn't parse.
    #[test]
    fn a_cold_byte_other_than_0_or_1_doesnt_parse() {
        let mut buf = [0u8; MAX_ACT];
        let (pk, range) = (PublicKey { p: [1; N], root: [2; N] }, LeafRange { lo: GENERAL_START, hi: 1 << 32 });
        let import = Act::ImportTestKey { key: 0, b: 23, range, pubkey: pk, vrf_root: [8; 40], seed: [9; 32], vrf_seed: [10; 32], network: records::Network { genesis_validators_root: [5; 32], chain_id: 6, genesis_time: 7 }, path: [[11; N]; H], ceiling: 0, fee: None, cold: true };
        let mut w = Writer::new(&mut buf);
        import.write(&mut w).unwrap();
        let n = w.len;
        assert_eq!(buf[n - 1], 1, "the last byte is `cold`");
        for bad in [0, 2, 0xFF] {
            let mut bytes = buf[..n].to_vec();
            bytes[n - 1] = bad;
            assert_eq!(Act::read(&bytes).is_some(), bad == 0, "cold byte {bad}");
        }
    }

    /// The 29 bytes a fee takes on the wire, as written out.
    fn fee_tail(fee: Option<Fee>) -> Vec<u8> {
        match fee {
            Some(Fee { address, at }) => [&[1u8][..], &address, &at.to_be_bytes()].concat(),
            None => vec![0; 29],
        }
    }

    /// `bytes` ends in a fee, and `parses` reads the message: flag 2 doesn't parse, and neither does flag 0 over a
    /// byte that isn't zero, whichever form the fee has.
    fn bad_fee_flags(bytes: &[u8], parses: impl Fn(&[u8]) -> bool) {
        let n = bytes.len();
        let mut flag2 = bytes.to_vec();
        flag2[n - 29] = 2;
        let mut nonzero = bytes.to_vec();
        nonzero[n - 29] = 0;
        nonzero[n - 1] ^= 1;
        assert!(parses(bytes) && !parses(&flag2) && !parses(&nonzero));
    }

    #[test]
    fn a_fee_flag_other_than_0_or_1_or_a_nonzero_none_doesnt_parse() {
        let mut buf = [0u8; MAX_ACT];
        let (pk, range) = (PublicKey { p: [1; N], root: [2; N] }, LeafRange { lo: GENERAL_START, hi: 1 << 32 });
        let marks = Marks { block_slot_next: 1, att_target_next: 2, att_source_min: 3, prefs_slot_next: 4, ptc_slot_next: 5 };
        for fee in [None, Some(Fee { address: [0xab; 20], at: 26 })] {
            let s = KeyStatus { next_leaf: 9, open: None, tokens: 35, anomalies: 1, cap_refusals: 2, phase: 0, board: 1, marks, pubkey: pk, b: 23, range, ceiling: 24, s_in: 25, fee, occasional: [0; 4], occasional_len: 0 };
            let mut w = Writer::new(&mut buf);
            s.write(&mut w).unwrap();
            let n = w.len;
            // The fee ends 17 bytes before KEY_STATUS does: the occasional count and four leaves follow it.
            bad_fee_flags(&buf[..n - 17], |b| KeyStatus::read(&[b, &buf[n - 17..n]].concat()).is_some());
            let import = Act::ImportTestKey { key: 0, b: 23, range, pubkey: pk, vrf_root: [8; 40], seed: [9; 32], vrf_seed: [10; 32], network: records::Network { genesis_validators_root: [5; 32], chain_id: 6, genesis_time: 7 }, path: [[11; N]; H], ceiling: 3, fee, cold: false };
            let mut w = Writer::new(&mut buf);
            import.write(&mut w).unwrap();
            // The fee ends one byte before the act does: the `cold` byte, 0, follows it.
            let end = w.len - 1;
            assert_eq!(buf[end], 0);
            bad_fee_flags(&buf[..end], |b| Act::read(&[b, &[0]].concat()).is_some());
        }
        // A KEY_STATUS whose occasional count is above 4 doesn't parse.
        let s = KeyStatus { next_leaf: 9, open: None, tokens: 35, anomalies: 1, cap_refusals: 2, phase: 0, board: 1, marks, pubkey: pk, b: 23, range, ceiling: 24, s_in: 25, fee: None, occasional: [0; 4], occasional_len: 0 };
        let mut w = Writer::new(&mut buf);
        s.write(&mut w).unwrap();
        let n = w.len;
        buf[n - 17] = 5;
        assert!(KeyStatus::read(&buf[..n]).is_none());
    }

    #[test]
    fn begin_carries_the_largest_body_in_a_u16_frame() {
        let body = [7u8; BLOCK_BODY];
        let b = Begin { key: 1, kind: 1, leaf: [2; N], path: core::array::from_fn(|i| [i as u8; N]), body: &body };
        let mut buf = [0u8; MAX_PAYLOAD];
        let mut w = Writer::new(&mut buf);
        b.write(&mut w).unwrap();
        let n = w.len;
        let r = Begin::read(&buf[..n]).unwrap();
        assert_eq!((r.key, r.kind, r.leaf, r.path, r.body), (b.key, b.kind, b.leaf, b.path, b.body));
        assert!(MAX_PAYLOAD <= u16::MAX as usize && MAX_REPLY <= u16::MAX as usize && BLOCK_BODY == 1952);
        assert!(Finish { key: 0, e: 0, m: [0; 40], c: 1 << 24 }.write(&mut Writer::new(&mut buf)).is_none());
    }

    #[test]
    fn a_leaf_range_lies_above_the_reserved_leaves_and_inside_the_tree() {
        let fits = |lo, hi, b| LeafRange { lo, hi }.fits(b);
        assert!(fits(1 << 20, 1 << 21, 21) && fits(u32::MAX, 1 << 32, 32));
        assert!(!fits((1 << 20) - 1, 1 << 21, 21) && !fits(1 << 20, (1 << 21) + 1, 21));
        assert!(!fits(1 << 20, 1 << 20, 21) && !fits(u32::MAX, 1 << 33, 33));
        let r = LeafRange { lo: u32::MAX - 1, hi: u32::MAX as u64 };
        assert!(!r.holds(u32::MAX - 2) && r.holds(u32::MAX - 1) && !r.holds(u32::MAX));
    }

    /// A whole `KEYS` reply comes back equal; the entries are read one by one, in order.
    #[test]
    fn a_keys_reply_round_trips() {
        let (held, free, damaged) = (
            KeyEntry { pubkey_hash: [1; 32], s_in: 7, slot: Some(3), phase: Some(0) },
            KeyEntry { pubkey_hash: [2; 32], s_in: 8, slot: None, phase: None },
            KeyEntry { pubkey_hash: [3; 32], s_in: 9, slot: Some(19), phase: Some(3) },
        );
        round(&held, KeyEntry::write, KeyEntry::read);
        round(&free, KeyEntry::write, KeyEntry::read);
        let entries: Vec<u8> = [held, free, damaged].iter().flat_map(|e| written(e)).collect();
        let mut schedule = Schedule { entries: [None; MAX_FORKS] };
        schedule.entries[..2].copy_from_slice(&[
            Some(records::ForkEntry { epoch: 0, version: [0, 0, 0, 1], slot_ms: 12_000, slots_per_epoch: 32, pq: true }),
            Some(records::ForkEntry { epoch: 50, version: [0, 0, 0, 2], slot_ms: 12_000, slots_per_epoch: 64, pq: false }),
        ]);
        let mut buf = [0u8; MAX_REPLY];
        let n = {
            let mut w = Writer::new(&mut buf);
            Keys::write_head([0xab; 32], &schedule, &mut w).unwrap();
            assert_eq!(w.len, 32 + 1 + 2 * FORK_LEN, "the hash, the count, two entries");
            w.put(&entries).unwrap();
            w.len
        };
        let keys = Keys::read(&buf[..n]).unwrap();
        assert_eq!((keys.schedule_hash, keys.schedule, keys.entries), ([0xab; 32], schedule, entries.as_slice()));
        assert_eq!(keys.iter().collect::<Vec<_>>(), [held, free, damaged]);
        assert_eq!(Keys::present(&schedule), Some(2));
    }

    /// The 42 bytes of an entry, as `KeyEntry::write` writes them.
    fn written(entry: &KeyEntry) -> [u8; KeyEntry::LEN] {
        let mut buf = [0u8; KeyEntry::LEN];
        let mut w = Writer::new(&mut buf);
        entry.write(&mut w).unwrap();
        buf
    }

    /// A count of 0 or above `MAX_FORKS`, a schedule with no entry or a gap, a length that is no whole number of entries,
    /// more than `K_TOMB` entries, and a slot without a phase or the other way round don't parse.
    #[test]
    fn a_keys_reply_that_isnt_whole_doesnt_parse() {
        let mut buf = [0u8; MAX_REPLY];
        let genesis = records::ForkEntry { epoch: 0, version: [0, 0, 0, 1], slot_ms: 12_000, slots_per_epoch: 32, pq: true };
        let mut schedule = Schedule { entries: [None; MAX_FORKS] };
        schedule.entries[0] = Some(genesis);
        let entry = KeyEntry { pubkey_hash: [4; 32], s_in: 1, slot: Some(0), phase: Some(1) };
        // `K_TOMB` entries parse, one more doesn't; the fullest reply fits `MAX_REPLY`, head and all.
        for k in 0..=K_TOMB {
            let n = {
                let mut w = Writer::new(&mut buf);
                Keys::write_head([0; 32], &schedule, &mut w).unwrap();
                for _ in 0..=k {
                    entry.write(&mut w).unwrap();
                }
                w.len
            };
            assert_eq!(Keys::read(&buf[..n]).is_some(), k < K_TOMB, "{} entries", k + 1);
        }
        assert!(32 + 1 + MAX_FORKS * FORK_LEN + K_TOMB * KeyEntry::LEN < MAX_REPLY);
        // No entry, or a gap: no head can be written.
        assert_eq!(Keys::present(&Schedule { entries: [None; MAX_FORKS] }), None);
        let mut gap = schedule;
        gap.entries[2] = Some(records::ForkEntry { epoch: 9, ..genesis });
        assert!(Keys::present(&gap).is_none() && Keys::write_head([0; 32], &gap, &mut Writer::new(&mut buf)).is_none());
        // Every entry present: the count is `MAX_FORKS`, and the head is whole.
        let all = Schedule { entries: core::array::from_fn(|i| Some(records::ForkEntry { epoch: i as u64, ..genesis })) };
        let n = {
            let mut w = Writer::new(&mut buf);
            Keys::write_head([0; 32], &all, &mut w).unwrap();
            w.len
        };
        assert_eq!((n, buf[32], Keys::read(&buf[..n]).unwrap().schedule), (33 + MAX_FORKS * FORK_LEN, MAX_FORKS as u8, all));
        // One entry more than there may be, though what follows the last one is whole key entries: none.
        buf[32] = MAX_FORKS as u8 + 1;
        assert!(Keys::read(&buf[..n]).is_none());
        // The count byte: 0, one above `MAX_FORKS`, 255.
        let n = {
            let mut w = Writer::new(&mut buf);
            Keys::write_head([0; 32], &schedule, &mut w).unwrap();
            for _ in 0..K_TOMB {
                entry.write(&mut w).unwrap();
            }
            w.len
        };
        for count in [0u8, MAX_FORKS as u8 + 1, 0xFF] {
            let mut bytes = buf[..n].to_vec();
            bytes[32] = count;
            assert!(Keys::read(&bytes).is_none(), "count {count}");
        }
        // A length that is no whole number of entries.
        assert!(Keys::read(&buf[..n + 1]).is_none());
        // A slot without a phase, and a phase without a slot.
        let head = 33 + FORK_LEN;
        for mix in [KeyEntry { slot: None, phase: Some(0), ..entry }, KeyEntry { slot: Some(0), phase: None, ..entry }] {
            let mut bytes = buf[..head].to_vec();
            bytes.extend_from_slice(&written(&mix));
            assert!(Keys::read(&bytes).is_none());
        }
    }
}
