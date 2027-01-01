//! The record format as the tests encode it themselves, independent of the store: for records a test puts into the
//! flash by hand, and to read back what the store wrote.
use super::*;

pub const KEY: u8 = 1;
pub const ITEM: u8 = 2;
pub const BOARD: u8 = 3;
pub const IDENTITY: u8 = 4;
pub const MANIFEST: u8 = 5;
pub const WIPED: u8 = 6;
pub const DAMAGED: u8 = 7;

/// CRC-32 (IEEE, reflected), bitwise.
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 == 0 { c >> 1 } else { 0xEDB8_8320 ^ (c >> 1) };
        }
    }
    !c
}

/// Big endian integers and fixed fields, in the order given.
#[derive(Default)]
pub struct Enc(Vec<u8>);

impl Enc {
    pub fn u8(mut self, v: u8) -> Self {
        self.0.push(v);
        self
    }
    pub fn u16(mut self, v: u16) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u32(mut self, v: u32) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u64(mut self, v: u64) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn bytes(mut self, b: &[u8]) -> Self {
        self.0.extend_from_slice(b);
        self
    }
    /// An `Option`: one byte 0 or 1, then the value or `len` zeros.
    pub fn opt(self, v: Option<&[u8]>, len: usize) -> Self {
        let mut e = self.u8(v.is_some() as u8);
        e = match v {
            Some(v) => e.bytes(v),
            None => e.bytes(&vec![0; len]),
        };
        e
    }
    pub fn body(self) -> Vec<u8> {
        self.0
    }
}

pub fn marks(e: Enc, m: &Marks) -> Enc {
    e.u64(m.block_slot_next).u64(m.att_target_next).u64(m.att_source_min).u64(m.prefs_slot_next).u64(m.ptc_slot_next)
}

pub fn tombstone(e: Enc, t: &Tombstone) -> Enc {
    let slot = t.slot.map(|s| [s]);
    marks(e.bytes(&t.pubkey_hash).u64(t.s_in).opt(slot.as_ref().map(|s| &s[..]), 1).u32(t.next_leaf), &t.marks)
}

/// A whole record: header word, body padded to words, final word with `seq`, `A_rec` and the CRC.
pub fn frame(kind: u8, id: u8, body: &[u8], seq: u64, a_rec: u32) -> Vec<u8> {
    let words = (body.len() + 15) / 16;
    let mut r = vec![0u8; 16 + 16 * words];
    r[0] = kind;
    r[1] = 2;
    r[2] = id;
    r[4..8].copy_from_slice(&(words as u32).to_be_bytes());
    r[8..16].copy_from_slice(&seq.to_be_bytes());
    r[16..16 + body.len()].copy_from_slice(body);
    let mut fin = [0u8; 16];
    fin[..8].copy_from_slice(&seq.to_be_bytes());
    fin[8..12].copy_from_slice(&a_rec.to_be_bytes());
    let mut covered = r.clone();
    covered.extend_from_slice(&fin[..12]);
    fin[12..].copy_from_slice(&crc32(&covered).to_be_bytes());
    r.extend_from_slice(&fin);
    r
}

/// A record's bytes as whole words.
pub fn words(bytes: &[u8]) -> Vec<[u8; 16]> {
    bytes.chunks(16).map(|c| c.try_into().unwrap()).collect()
}

pub fn key_body(hash: &[u8; 32], s_in: u64, k: &KeyRecord) -> Vec<u8> {
    let mut e = Enc::default().bytes(hash).u64(s_in).u32(k.next_leaf);
    e = marks(e, &k.marks).u32(k.anomalies).u32(k.anomaly_base);
    for m in k.last_m {
        e = e.opt(m.as_ref().map(|m| &m[..]), 40);
    }
    let in_flight = k.in_flight.map(|f| {
        let stage = match f.stage {
            Stage::Open => vec![0, 0, 0, 0, 0],
            Stage::Committed { c } => [vec![1], c.to_be_bytes().to_vec()].concat(),
            Stage::Used => vec![2, 0, 0, 0, 0],
        };
        [f.e.to_be_bytes().to_vec(), f.m.to_vec(), vec![f.r0.is_some() as u8], f.r0.map_or(vec![0; 20], |n| n.to_vec()), stage].concat()
    });
    e = e.opt(in_flight.as_deref(), 70);
    for v in k.occasional {
        e = e.u32(v);
    }
    let phase = match k.phase {
        Phase::Active => 0,
        Phase::Cold => 1,
        Phase::FrozenAnomaly => 2,
        Phase::FrozenDamage => 3,
        Phase::Retired => 4,
    };
    e = e.u8(k.occasional_len).u64(k.bucket).u8(phase).u8(k.recovered as u8).opt(k.fee.as_ref().map(|f| &f[..]), 20);
    e.u64(k.fee_at).body()
}

pub fn fork(e: Enc, f: &ForkEntry) -> Enc {
    e.u64(f.epoch).bytes(&f.version).u32(f.slot_ms).u32(f.slots_per_epoch).u8(f.pq as u8)
}

pub fn board_body(b: &BoardRecord) -> Vec<u8> {
    let mut e = Enc::default();
    for t in b.tombstones {
        let enc = t.as_ref().map(|t| tombstone(Enc::default(), t).body());
        e = e.opt(enc.as_deref(), 86);
    }
    for f in b.schedule.entries {
        let enc = f.as_ref().map(|f| fork(Enc::default(), f).body());
        e = e.opt(enc.as_deref(), 21);
    }
    for c in b.ceilings {
        e = e.u64(c);
    }
    e.body()
}

/// `heads`: kind, id, address, `seq`.
pub fn manifest_body(heads: &[(u8, u8, u16, u64)], retired: u8, spare: u8, wiped: u16) -> Vec<u8> {
    let mut e = Enc::default().u8(heads.len() as u8).u8(retired).u8(spare).u8(0).u16(wiped).bytes(&[0; 2]);
    for (kind, id, addr, seq) in heads {
        e = e.u8(kind << 5 | id).u16(*addr).bytes(&seq.to_be_bytes()[3..]);
    }
    e.body()
}

/// The manifest at `addr` as the flash holds it: its heads, retired mask, spare, wiped record; `None` unless whole.
pub fn read_manifest(w: &World, addr: usize) -> Option<(Vec<(u8, u8, u16, u64)>, u8, u8, u16)> {
    let (kind, _id, words) = header(w, addr)?;
    if kind != MANIFEST {
        return None;
    }
    let bytes: Vec<u8> = (0..words + 2).flat_map(|i| w.word(addr + i)).collect();
    let body = &bytes[16..16 + 16 * words];
    let n = body[0] as usize;
    if (8 + 8 * n + 15) / 16 != words {
        return None;
    }
    let heads = (0..n)
        .map(|i| {
            let at = 8 + 8 * i;
            (body[at] >> 5, body[at] & 0x1F, u16::from_be_bytes([body[at + 1], body[at + 2]]), u64::from_be_bytes([0, 0, 0, body[at + 3], body[at + 4], body[at + 5], body[at + 6], body[at + 7]]))
        })
        .collect();
    Some((heads, body[1], body[2], u16::from_be_bytes([body[4], body[5]])))
}

/// The header word of the record at `addr`: kind, id, body length in words.
pub fn header(w: &World, addr: usize) -> Option<(u8, u8, usize)> {
    let h = w.word(addr);
    if h == BLANK || h[1] != 2 {
        return None;
    }
    Some((h[0], h[2], u32::from_be_bytes(h[4..8].try_into().unwrap()) as usize))
}

/// Puts whole words into the flash behind the store's back.
pub fn put(w: &mut World, addr: usize, bytes: &[u8]) {
    for (i, word) in words(bytes).into_iter().enumerate() {
        w.words[addr + i] = word;
    }
}

pub fn item_body(i: &KeyItem) -> Vec<u8> {
    Enc::default()
        .bytes(&i.pubkey.p)
        .bytes(&i.pubkey.root)
        .u8(i.b)
        .u32(i.range.lo)
        .u64(i.range.hi)
        .bytes(&i.vrf_root)
        .bytes(&i.network.genesis_validators_root)
        .u64(i.network.chain_id)
        .u64(i.network.genesis_time)
        .bytes(&i.sealed_seed)
        .bytes(&i.sealed_prf)
        .bytes(&i.sealed_vrf)
        .body()
}

pub fn identity_body(i: &Identity, blob: &[u8]) -> Vec<u8> {
    Enc::default().bytes(&i.board_id).bytes(&i.admin_hash).u8(i.rdp_level).u32(i.generation).u32(i.a_hw).u16(blob.len() as u16).bytes(blob).body()
}

pub fn wiped_body(next_admin: &[u8; 32], tombstones: &[Option<Tombstone>; K_TOMB], generation: u32, a_hw: u32) -> Vec<u8> {
    let mut e = Enc::default().bytes(next_admin);
    for t in tombstones {
        let enc = t.as_ref().map(|t| tombstone(Enc::default(), t).body());
        e = e.opt(enc.as_deref(), 86);
    }
    e.u32(generation).u32(a_hw).body()
}

/// A damaged key record's body: the kind, the flag and the kept floors, or zeros.
pub fn damaged_key_body(floors: Option<&[u8; 32]>, next_leaf: u32, m: &Marks) -> Vec<u8> {
    match floors {
        Some(hash) => marks(Enc::default().u8(KEY).u8(1).bytes(hash).u32(next_leaf), m),
        None => Enc::default().u8(KEY).u8(0).bytes(&vec![0; 32 + 4 + 40]),
    }
    .body()
}
