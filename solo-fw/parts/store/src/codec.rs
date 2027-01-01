//! The record bodies: fields in the order of the struct, integers big endian, an `Option` as one byte 0 or 1 and
//! then the value or zeros, enums as one byte. A value the decoder doesn't know makes the record unreadable, never a
//! default.
use crate::format::{words_of, KIND_ITEM, KIND_KEY};
use crate::Wiped;
use solo_api::records::*;
use solo_api::{K_MAX, K_TOMB, MAX_FORKS, PublicKey};

pub(crate) const MARKS_LEN: usize = 5 * 8;
const FLOORS_LEN: usize = 32 + 4 + MARKS_LEN;
pub(crate) const TOMBSTONE_LEN: usize = 1 + 32 + 8 + (1 + 1) + 4 + MARKS_LEN;
const FORK_LEN: usize = 1 + 8 + 4 + 4 + 4 + 1;
const IN_FLIGHT_LEN: usize = 1 + 4 + 40 + (1 + 20) + (1 + 4);
pub(crate) const KEY_BODY: usize = 32 + 8 + 4 + MARKS_LEN + 4 + 4 + 5 * (1 + 40) + IN_FLIGHT_LEN + 16 + 1 + 8 + 1 + 1 + (1 + 20) + 8;
pub(crate) const ITEM_BODY: usize = 20 + 20 + 1 + 4 + 8 + 40 + 32 + 8 + 8 + 3 * 64;
pub(crate) const BOARD_BODY: usize = K_TOMB * TOMBSTONE_LEN + MAX_FORKS * FORK_LEN + K_MAX * 8;
pub(crate) const WIPED_BODY: usize = 32 + K_TOMB * TOMBSTONE_LEN + 4 + 4;
/// The body of a damaged head: the original kind; for a key's record a flag and its kept floors, or zeros.
pub(crate) const DAMAGED_KEY_BODY: usize = 1 + 1 + FLOORS_LEN;
/// The fixed fields of the identity record, with the blob length; the blob follows.
pub(crate) const IDENTITY_FIXED: usize = 32 + 32 + 1 + 4 + 4 + 2;

/// A key's kept floors: its pubkey hash, `next_leaf` and the five marks, as a damaged head keeps them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Floors {
    pub hash: [u8; 32],
    pub next_leaf: u32,
    pub marks: Marks,
}

fn put_floors(w: &mut Writer, f: &Floors) -> Option<()> {
    w.bytes(&f.hash)?;
    w.u32(f.next_leaf)?;
    put_marks(w, &f.marks)
}

fn get_floors(r: &mut Reader) -> Option<Floors> {
    Some(Floors { hash: r.arr()?, next_leaf: r.u32()?, marks: get_marks(r)? })
}

/// Writes fields into a buffer; `None` when it is full.
pub(crate) struct Writer<'a> {
    out: &'a mut [u8],
    pos: usize,
}
impl<'a> Writer<'a> {
    pub fn new(out: &'a mut [u8]) -> Self {
        Self { out, pos: 0 }
    }
    pub fn bytes(&mut self, b: &[u8]) -> Option<()> {
        let to = self.pos.checked_add(b.len())?;
        self.out.get_mut(self.pos..to)?.copy_from_slice(b);
        self.pos = to;
        Some(())
    }
    pub fn u8(&mut self, v: u8) -> Option<()> {
        self.bytes(&[v])
    }
    pub fn u16(&mut self, v: u16) -> Option<()> {
        self.bytes(&v.to_be_bytes())
    }
    pub fn u32(&mut self, v: u32) -> Option<()> {
        self.bytes(&v.to_be_bytes())
    }
    pub fn u64(&mut self, v: u64) -> Option<()> {
        self.bytes(&v.to_be_bytes())
    }
}

const ZEROS: [u8; 128] = [0; 128];

/// An `Option`: the flag, then the value or `size` zero bytes.
pub(crate) fn put_opt<T>(w: &mut Writer, v: &Option<T>, size: usize, f: impl FnOnce(&mut Writer, &T) -> Option<()>) -> Option<()> {
    w.u8(v.is_some() as u8)?;
    match v {
        Some(x) => f(w, x),
        None => w.bytes(ZEROS.get(..size)?),
    }
}

/// Reads fields off the front of a body; `None` at anything unknown or short.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let to = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..to)?;
        self.pos = to;
        Some(s)
    }
    pub fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.arr::<1>().map(|b| b[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.arr().map(u16::from_be_bytes)
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.arr().map(u32::from_be_bytes)
    }
    pub fn u64(&mut self) -> Option<u64> {
        self.arr().map(u64::from_be_bytes)
    }
    /// A `bool`: one byte, 0 or 1.
    pub fn on(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    /// An `Option`: a flag of 1 takes the value; a flag of 0 needs `size` zero bytes.
    pub fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<Option<T>> {
        let (flag, from) = (self.u8()?, self.pos);
        let v = f(self);
        if flag == 1 {
            return v.map(Some);
        }
        let zeros = self.buf.get(from..self.pos).is_some_and(|b| b.iter().all(|&x| x == 0));
        (flag == 0 && zeros).then_some(None)
    }
    /// The body ends here: what is left is only the zero padding to whole words.
    pub fn rest_zero(&self) -> Option<()> {
        self.buf.get(self.pos..).filter(|r| r.iter().all(|&b| b == 0)).map(|_| ())
    }
}

fn put_marks(w: &mut Writer, m: &Marks) -> Option<()> {
    for v in [m.block_slot_next, m.att_target_next, m.att_source_min, m.prefs_slot_next, m.ptc_slot_next] {
        w.u64(v)?;
    }
    Some(())
}

fn get_marks(r: &mut Reader) -> Option<Marks> {
    let block_slot_next = r.u64()?;
    let att_target_next = r.u64()?;
    let att_source_min = r.u64()?;
    let prefs_slot_next = r.u64()?;
    let ptc_slot_next = r.u64()?;
    Some(Marks { block_slot_next, att_target_next, att_source_min, prefs_slot_next, ptc_slot_next })
}

fn put_tombstone(w: &mut Writer, t: &Tombstone) -> Option<()> {
    w.bytes(&t.pubkey_hash)?;
    w.u64(t.s_in)?;
    put_opt(w, &t.slot, 1, |w, s| w.u8(*s))?;
    w.u32(t.next_leaf)?;
    put_marks(w, &t.marks)
}

fn get_tombstone(r: &mut Reader) -> Option<Tombstone> {
    let pubkey_hash = r.arr()?;
    let s_in = r.u64()?;
    let slot = r.opt(|r| r.u8())?;
    if slot.is_some_and(|s| s >= K_MAX as u8) {
        return None;
    }
    let next_leaf = r.u32()?;
    Some(Tombstone { pubkey_hash, s_in, slot, next_leaf, marks: get_marks(r)? })
}

fn put_fork(w: &mut Writer, e: &ForkEntry) -> Option<()> {
    w.u64(e.epoch)?;
    w.bytes(&e.version)?;
    w.u32(e.slot_ms)?;
    w.u32(e.slots_per_epoch)?;
    w.u8(e.pq as u8)
}

fn get_fork(r: &mut Reader) -> Option<ForkEntry> {
    let epoch = r.u64()?;
    let version = r.arr()?;
    let slot_ms = r.u32()?;
    let slots_per_epoch = r.u32()?;
    Some(ForkEntry { epoch, version, slot_ms, slots_per_epoch, pq: r.on()? })
}

/// `Stage` as one byte, then `c` as u32, zero unless `Committed`.
fn put_stage(w: &mut Writer, s: Stage) -> Option<()> {
    let (tag, c) = match s {
        Stage::Open => (0, 0),
        Stage::Committed { c } => (1, c),
        Stage::Used => (2, 0),
    };
    w.u8(tag)?;
    w.u32(c)
}

fn get_stage(r: &mut Reader) -> Option<Stage> {
    let tag = r.u8()?;
    let c = r.u32()?;
    match (tag, c) {
        (0, 0) => Some(Stage::Open),
        (1, c) => Some(Stage::Committed { c }),
        (2, 0) => Some(Stage::Used),
        _ => None,
    }
}

/// `Phase` as one byte, in the order of the enum.
fn put_phase(w: &mut Writer, p: Phase) -> Option<()> {
    w.u8(match p {
        Phase::Active => 0,
        Phase::Cold => 1,
        Phase::FrozenAnomaly => 2,
        Phase::FrozenDamage => 3,
        Phase::Retired => 4,
    })
}

fn get_phase(r: &mut Reader) -> Option<Phase> {
    Some(match r.u8()? {
        0 => Phase::Active,
        1 => Phase::Cold,
        2 => Phase::FrozenAnomaly,
        3 => Phase::FrozenDamage,
        4 => Phase::Retired,
        _ => return None,
    })
}

/// The key record's body: the pubkey hash and `s_in`, written at the key's arrival and carried unchanged, then the record.
pub(crate) fn put_key(w: &mut Writer, hash: &[u8; 32], s_in: u64, k: &KeyRecord) -> Option<()> {
    w.bytes(hash)?;
    w.u64(s_in)?;
    w.u32(k.next_leaf)?;
    put_marks(w, &k.marks)?;
    w.u32(k.anomalies)?;
    w.u32(k.anomaly_base)?;
    for m in k.last_m {
        put_opt(w, &m, 40, |w, m| w.bytes(m))?;
    }
    put_opt(w, &k.in_flight, IN_FLIGHT_LEN - 1, |w, f| {
        w.u32(f.e)?;
        w.bytes(&f.m)?;
        put_opt(w, &f.r0, 20, |w, n| w.bytes(n))?;
        put_stage(w, f.stage)
    })?;
    for v in k.occasional {
        w.u32(v)?;
    }
    w.u8(k.occasional_len)?;
    w.u64(k.bucket)?;
    put_phase(w, k.phase)?;
    w.u8(k.recovered as u8)?;
    put_opt(w, &k.fee, 20, |w, f| w.bytes(f))?;
    w.u64(k.fee_at)
}

/// The hash, `s_in` and the record.
pub(crate) fn get_key(r: &mut Reader) -> Option<([u8; 32], u64, KeyRecord)> {
    let (hash, s_in, next_leaf) = (r.arr()?, r.u64()?, r.u32()?);
    let (marks, anomalies, anomaly_base) = (get_marks(r)?, r.u32()?, r.u32()?);
    let mut last_m = [None; 5];
    for m in &mut last_m {
        *m = r.opt(|r| r.arr())?;
    }
    let in_flight = r.opt(|r| {
        Some(InFlight { e: r.u32()?, m: r.arr()?, r0: r.opt(|r| r.arr())?, stage: get_stage(r)? })
    })?;
    let occasional = [r.u32()?, r.u32()?, r.u32()?, r.u32()?];
    let (occasional_len, bucket, phase) = (r.u8()?, r.u64()?, get_phase(r)?);
    if occasional_len > 4 {
        return None;
    }
    let recovered = r.on()?;
    let fee = r.opt(|r| r.arr())?;
    let fee_at = r.u64()?;
    r.rest_zero()?;
    Some((hash, s_in, KeyRecord { next_leaf, marks, anomalies, anomaly_base, last_m, in_flight, occasional, occasional_len, bucket, phase, recovered, fee, fee_at }))
}

pub(crate) fn put_item(w: &mut Writer, i: &KeyItem) -> Option<()> {
    w.bytes(&i.pubkey.p)?;
    w.bytes(&i.pubkey.root)?;
    w.u8(i.b)?;
    w.u32(i.range.lo)?;
    w.u64(i.range.hi)?;
    w.bytes(&i.vrf_root)?;
    w.bytes(&i.network.genesis_validators_root)?;
    w.u64(i.network.chain_id)?;
    w.u64(i.network.genesis_time)?;
    w.bytes(&i.sealed_seed)?;
    w.bytes(&i.sealed_prf)?;
    w.bytes(&i.sealed_vrf)
}

pub(crate) fn get_item(r: &mut Reader) -> Option<KeyItem> {
    let pubkey = PublicKey { p: r.arr()?, root: r.arr()? };
    let (b, lo, hi) = (r.u8()?, r.u32()?, r.u64()?);
    let (vrf_root, genesis_validators_root) = (r.arr()?, r.arr()?);
    let (chain_id, genesis_time) = (r.u64()?, r.u64()?);
    let network = Network { genesis_validators_root, chain_id, genesis_time };
    let (sealed_seed, sealed_prf, sealed_vrf) = (r.arr()?, r.arr()?, r.arr()?);
    r.rest_zero()?;
    Some(KeyItem { pubkey, b, range: LeafRange { lo, hi }, vrf_root, network, sealed_seed, sealed_prf, sealed_vrf })
}

pub(crate) fn put_board(w: &mut Writer, b: &BoardRecord) -> Option<()> {
    for t in &b.tombstones {
        put_opt(w, t, TOMBSTONE_LEN - 1, put_tombstone)?;
    }
    for e in &b.schedule.entries {
        put_opt(w, e, FORK_LEN - 1, put_fork)?;
    }
    for c in b.ceilings {
        w.u64(c)?;
    }
    Some(())
}

pub(crate) fn get_board(r: &mut Reader) -> Option<BoardRecord> {
    let mut tombstones = [None; K_TOMB];
    for t in &mut tombstones {
        *t = r.opt(get_tombstone)?;
    }
    let mut entries = [None; MAX_FORKS];
    for e in &mut entries {
        *e = r.opt(get_fork)?;
    }
    let mut ceilings = [0; K_MAX];
    for c in &mut ceilings {
        *c = r.u64()?;
    }
    r.rest_zero()?;
    Some(BoardRecord { tombstones, schedule: Schedule { entries }, ceilings })
}

/// The identity's fixed fields (the running `rdp_level` is the store's choice), then the blob length and the blob.
pub(crate) fn put_identity(w: &mut Writer, i: &Identity, blob: &[u8]) -> Option<()> {
    w.bytes(&i.board_id)?;
    w.bytes(&i.admin_hash)?;
    w.u8(i.rdp_level)?;
    w.u32(i.generation)?;
    w.u32(i.a_hw)?;
    w.u16(u16::try_from(blob.len()).ok()?)?;
    w.bytes(blob)
}

/// The identity and the blob length; the blob is what follows in the body.
pub(crate) fn get_identity(r: &mut Reader) -> Option<(Identity, usize)> {
    let board_id = r.arr()?;
    let admin_hash = r.arr()?;
    let rdp_level = r.u8()?;
    if rdp_level > 2 {
        return None;
    }
    let (generation, a_hw, blob_len) = (r.u32()?, r.u32()?, r.u16()? as usize);
    if blob_len > IDENTITY_BLOB_MAX {
        return None;
    }
    r.take(blob_len)?;
    r.rest_zero()?;
    Some((Identity { board_id, admin_hash, rdp_level, generation, a_hw }, blob_len))
}

/// The wiped record's body: next admin, the tombstones, `G`, `A_hw`.
pub(crate) fn put_wiped(w: &mut Writer, x: &Wiped) -> Option<()> {
    w.bytes(&x.next_admin)?;
    for t in &x.tombstones {
        put_opt(w, t, TOMBSTONE_LEN - 1, put_tombstone)?;
    }
    w.u32(x.generation)?;
    w.u32(x.a_hw)
}

pub(crate) fn get_wiped(r: &mut Reader) -> Option<Wiped> {
    let next_admin = r.arr()?;
    let mut tombstones = [None; K_TOMB];
    for t in &mut tombstones {
        *t = r.opt(get_tombstone)?;
    }
    let (generation, a_hw) = (r.u32()?, r.u32()?);
    r.rest_zero()?;
    Some(Wiped { next_admin, tombstones, generation, a_hw })
}

/// A damaged head's body (kind 7): the original kind; for a key's record a flag and its kept floors, or zeros.
pub(crate) fn put_damaged(w: &mut Writer, kind: u8, floors: Option<&Floors>) -> Option<()> {
    w.u8(kind)?;
    if kind != KIND_KEY {
        return Some(());
    }
    put_opt(w, &floors.copied(), FLOORS_LEN, put_floors)
}

/// Whether a damaged head is a key's record (`true`) or an item, with the key's kept floors, if it has them.
pub(crate) fn get_damaged(r: &mut Reader, words: usize) -> Option<(bool, Option<Floors>)> {
    let kind = r.u8()?;
    if kind == KIND_ITEM && words == 1 {
        r.rest_zero()?;
        return Some((false, None));
    }
    if kind != KIND_KEY || words != words_of(DAMAGED_KEY_BODY) {
        return None;
    }
    let floors = r.opt(get_floors)?;
    r.rest_zero()?;
    Some((true, floors))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(buf: &mut [u8], f: impl FnOnce(&mut Writer)) -> usize {
        let mut w = Writer::new(buf);
        f(&mut w);
        w.pos
    }

    fn key_record() -> KeyRecord {
        KeyRecord {
            next_leaf: 1 << 20,
            marks: Marks { block_slot_next: 1, att_target_next: 2, att_source_min: 3, prefs_slot_next: 4, ptc_slot_next: 5 },
            anomalies: 6,
            anomaly_base: 7,
            last_m: [None, Some([8; 40]), None, Some([9; 40]), Some([10; 40])],
            in_flight: Some(InFlight { e: 10, m: [11; 40], r0: Some([12; 20]), stage: Stage::Committed { c: 13 } }),
            occasional: [14, 15, 16, 17],
            occasional_len: 2,
            bucket: 18,
            phase: Phase::FrozenAnomaly,
            recovered: true,
            fee: Some([15; 20]),
            fee_at: 16,
        }
    }

    fn tomb(n: u8) -> Tombstone {
        Tombstone { pubkey_hash: [n; 32], s_in: n as u64, slot: Some(n % 20), next_leaf: n as u32, marks: key_record().marks }
    }

    /// Every record type decodes to what was encoded.
    #[test]
    fn records_round_trip() {
        let mut buf = [0u8; 13 * 1024];
        let key = key_record();
        assert_eq!(enc(&mut buf, |w| put_key(w, &[1; 32], 77, &key).unwrap()), KEY_BODY);
        assert_eq!(get_key(&mut Reader::new(&buf[..KEY_BODY])), Some(([1; 32], 77, key)));
        let item = KeyItem {
            pubkey: PublicKey { p: [1; 20], root: [2; 20] },
            b: 23,
            range: LeafRange { lo: 1 << 20, hi: 1 << 32 },
            vrf_root: [3; 40],
            network: Network { genesis_validators_root: [4; 32], chain_id: 5, genesis_time: 6 },
            sealed_seed: [7; 64],
            sealed_prf: [8; 64],
            sealed_vrf: [9; 64],
        };
        assert_eq!(enc(&mut buf, |w| put_item(w, &item).unwrap()), ITEM_BODY);
        assert_eq!(get_item(&mut Reader::new(&buf[..ITEM_BODY])), Some(item));
        let board = BoardRecord {
            tombstones: core::array::from_fn(|i| (i % 3 == 0).then(|| tomb(i as u8))),
            schedule: Schedule {
                entries: core::array::from_fn(|i| {
                    (i % 2 == 0).then(|| ForkEntry { epoch: i as u64, version: [1, 2, 3, 4], slot_ms: 12_000, slots_per_epoch: 32, pq: i % 4 == 0 })
                }),
            },
            ceilings: core::array::from_fn(|i| i as u64),
        };
        assert_eq!(enc(&mut buf, |w| put_board(w, &board).unwrap()), BOARD_BODY);
        assert_eq!(get_board(&mut Reader::new(&buf[..BOARD_BODY])), Some(board));
        let wiped = Wiped { next_admin: [5; 32], tombstones: core::array::from_fn(|i| (i % 2 == 1).then(|| Tombstone { slot: None, ..tomb(i as u8) })), generation: 3, a_hw: 4 };
        assert_eq!(enc(&mut buf, |w| put_wiped(w, &wiped).unwrap()), WIPED_BODY);
        assert_eq!(get_wiped(&mut Reader::new(&buf[..WIPED_BODY])), Some(wiped));
        let identity = Identity { board_id: [1; 32], admin_hash: [2; 32], rdp_level: 2, generation: 3, a_hw: 4 };
        assert_eq!(enc(&mut buf, |w| put_identity(w, &identity, &[7; 100]).unwrap()), IDENTITY_FIXED + 100);
        assert_eq!(get_identity(&mut Reader::new(&buf[..IDENTITY_FIXED + 100])), Some((identity, 100)));
        // The lengths the frames allow follow from these.
        // KEY_BODY grew by 41 (one more last_m): was 383 bytes / 24 words, now 424 / 27.
        assert_eq!((KEY_BODY + 15) / 16, 27);
        assert_eq!((ITEM_BODY + 15) / 16, 21);
        assert_eq!((BOARD_BODY + 15) / 16, 380);
        assert_eq!((WIPED_BODY + 15) / 16, 351);
        assert_eq!((DAMAGED_KEY_BODY + 15) / 16, 5);
        let floors = Floors { hash: [3; 32], next_leaf: 7, marks: key_record().marks };
        assert_eq!(enc(&mut buf, |w| put_damaged(w, KIND_KEY, Some(&floors)).unwrap()), DAMAGED_KEY_BODY);
        assert_eq!(get_damaged(&mut Reader::new(&buf[..DAMAGED_KEY_BODY]), 5), Some((true, Some(floors))));
        assert_eq!(enc(&mut buf, |w| put_damaged(w, KIND_KEY, None).unwrap()), DAMAGED_KEY_BODY);
        assert_eq!(get_damaged(&mut Reader::new(&buf[..DAMAGED_KEY_BODY]), 5), Some((true, None)));
        enc(&mut buf, |w| put_damaged(w, KIND_ITEM, None).unwrap());
        assert_eq!(get_damaged(&mut Reader::new(&buf[..1]), 1), Some((false, None)));
    }

    /// A value the decoder doesn't know makes the record unreadable: a `c` on another stage, bytes under a `None`, a
    /// phase past the last one, an RDP level outside 0 to 2.
    #[test]
    fn unknown_values_are_unreadable() {
        let mut buf = [0u8; 13 * 1024];
        let key = key_record();
        let (last_m_at, in_flight_at) = (32 + 8 + 4 + MARKS_LEN + 4 + 4, 32 + 8 + 4 + MARKS_LEN + 4 + 4 + 5 * 41);
        let (stage_tag_at, phase_at) = (in_flight_at + 1 + 4 + 40 + 1 + 20, in_flight_at + IN_FLIGHT_LEN + 16 + 1 + 8);
        enc(&mut buf, |w| put_key(w, &[1; 32], 77, &key).unwrap());
        buf[stage_tag_at] = 0;
        assert!(get_key(&mut Reader::new(&buf[..KEY_BODY])).is_none());
        enc(&mut buf, |w| put_key(w, &[1; 32], 77, &KeyRecord { last_m: [None, Some([7; 40]), None, None, None], ..key }).unwrap());
        buf[last_m_at + 41] = 0;
        assert!(get_key(&mut Reader::new(&buf[..KEY_BODY])).is_none());
        enc(&mut buf, |w| put_key(w, &[1; 32], 77, &key).unwrap());
        buf[phase_at] = 5;
        assert!(get_key(&mut Reader::new(&buf[..KEY_BODY])).is_none());
        enc(&mut buf, |w| put_key(w, &[1; 32], 77, &key).unwrap());
        assert!(get_key(&mut Reader::new(&buf[..KEY_BODY - 1])).is_none());
        // An occasional_len above 4 doesn't decode.
        let occasional_len_at = in_flight_at + IN_FLIGHT_LEN + 16;
        enc(&mut buf, |w| put_key(w, &[1; 32], 77, &KeyRecord { occasional_len: 5, ..key }).unwrap());
        assert_eq!(buf[occasional_len_at], 5);
        assert!(get_key(&mut Reader::new(&buf[..KEY_BODY])).is_none());
        let identity = Identity { board_id: [1; 32], admin_hash: [2; 32], rdp_level: 3, generation: 3, a_hw: 4 };
        enc(&mut buf, |w| put_identity(w, &identity, &[]).unwrap());
        assert!(get_identity(&mut Reader::new(&buf[..IDENTITY_FIXED])).is_none());
    }
}
