//! The record frame: a header word, the body zero-padded to whole words, a final word with `seq`, `A_rec` and the
//! CRC over everything before it; and the manifest, which names the heads.
use crate::codec::*;
use crate::crc::crc32;
use crate::*;

pub(crate) const KIND_KEY: u8 = 1;
pub(crate) const KIND_ITEM: u8 = 2;
pub(crate) const KIND_BOARD: u8 = 3;
pub(crate) const KIND_IDENTITY: u8 = 4;
pub(crate) const KIND_MANIFEST: u8 = 5;
pub(crate) const KIND_WIPED: u8 = 6;
pub(crate) const KIND_DAMAGED: u8 = 7;
const VERSION: u8 = 2;
pub(crate) const BLANK: [u8; 16] = [0xFF; 16];
const MANIFEST_HEAD: usize = 8;
const MANIFEST_ENTRY: usize = 8;

pub(crate) const fn words_of(bytes: usize) -> usize {
    (bytes + 15) / 16
}

/// The body lengths, in words, that each kind allows (an identity's and a manifest's depend on their contents).
pub(crate) fn length_ok(kind: u8, words: usize) -> bool {
    match kind {
        KIND_KEY => words == words_of(KEY_BODY),
        KIND_ITEM => words == words_of(ITEM_BODY),
        KIND_BOARD => words == words_of(BOARD_BODY),
        KIND_WIPED => words == words_of(WIPED_BODY),
        KIND_DAMAGED => words == 1 || words == words_of(DAMAGED_KEY_BODY),
        KIND_MANIFEST => (1..=words_of(MANIFEST_HEAD + MANIFEST_ENTRY * MAX_HEADS)).contains(&words),
        KIND_IDENTITY => (words_of(IDENTITY_FIXED)..=words_of(IDENTITY_FIXED + IDENTITY_BLOB_MAX)).contains(&words),
        _ => false,
    }
}

pub(crate) struct Header {
    pub kind: u8,
    pub id: u8,
    pub words: usize,
    pub seq: u64,
}

impl Header {
    /// `kind u8 | version u8 = 2 | id u8 | 0 | body length in words u32 | seq u64`: only what the format allows.
    pub fn parse(w: [u8; 16]) -> Option<Self> {
        let (kind, version, id, pad) = (w[0], w[1], w[2], w[3]);
        let words = u32::from_be_bytes(w[4..8].try_into().ok()?) as usize;
        let seq = u64::from_be_bytes(w[8..16].try_into().ok()?);
        let id_ok = if matches!(kind, KIND_KEY | KIND_ITEM | KIND_DAMAGED) { id < K_MAX as u8 } else { id == 0 };
        (version == VERSION && pad == 0 && length_ok(kind, words) && id_ok).then_some(Self { kind, id, words, seq })
    }
}

/// Lays a record into `buf` around its body, already at `buf[16..16 + body_len]`; gives its length in words.
pub(crate) fn frame(buf: &mut [u8], kind: u8, id: u8, body_len: usize, seq: u64, a_rec: u32) -> Option<usize> {
    let words = words_of(body_len);
    if !length_ok(kind, words) {
        return None;
    }
    let (body_end, total) = (16 + 16 * words, 32 + 16 * words);
    let out = buf.get_mut(..total)?;
    out[..16].fill(0);
    out[0] = kind;
    out[1] = VERSION;
    out[2] = id;
    out[4..8].copy_from_slice(&(words as u32).to_be_bytes());
    out[8..16].copy_from_slice(&seq.to_be_bytes());
    out[16 + body_len..body_end].fill(0);
    out[body_end..body_end + 8].copy_from_slice(&seq.to_be_bytes());
    out[body_end + 8..body_end + 12].copy_from_slice(&a_rec.to_be_bytes());
    let crc = crc32(&[&out[..body_end + 12]]);
    out[body_end + 12..body_end + 16].copy_from_slice(&crc.to_be_bytes());
    Some(total / 16)
}

/// One head as the manifest names it.
#[derive(Clone, Copy)]
pub(crate) struct Head {
    pub kind: u8,
    pub id: u8,
    pub addr: u16,
    pub seq: u64,
}

/// The manifest as read: where it lies, what it names and its registers.
#[derive(Clone, Copy)]
pub(crate) struct Man {
    pub addr: usize,
    pub seq: u64,
    pub a_rec: u32,
    pub retired: u8,
    pub spare: u8,
    pub wiped: u16,
    pub n: usize,
    pub heads: [Head; MAX_HEADS],
}

impl Man {
    pub fn head(&self, kind: u8, id: u8) -> Option<&Head> {
        self.heads[..self.n].iter().find(|h| h.kind == kind && h.id == id)
    }
    pub fn seg(&self) -> usize {
        self.addr / SEG_WORDS
    }
}

/// `number of heads | retired mask | spare | 0 | wiped record's address | 0 0`, then per head `kind << 5 | id`, address, `seq`.
pub(crate) fn get_manifest(r: &mut Reader, addr: usize, words: usize) -> Option<Man> {
    let n = r.u8()? as usize;
    let retired = r.u8()?;
    let spare = r.u8()?;
    let (pad, wiped, tail) = (r.u8()?, r.u16()?, r.arr::<2>()?);
    if n > MAX_HEADS || retired & 0xF0 != 0 || !(spare < SEGMENTS as u8 || spare == NO_SEG) || pad != 0 || tail != [0; 2]
        || !(wiped < WORDS as u16 || wiped == NO_ADDR) || words != words_of(MANIFEST_HEAD + MANIFEST_ENTRY * n)
    {
        return None;
    }
    let mut heads = [Head { kind: 0, id: 0, addr: 0, seq: 0 }; MAX_HEADS];
    for i in 0..n {
        let tag = r.u8()?;
        let (kind, id) = (tag >> 5, tag & 0x1F);
        let address = r.u16()?;
        let mut be = [0u8; 8];
        be[3..].copy_from_slice(&r.arr::<5>()?);
        let seq = u64::from_be_bytes(be);
        let slot = matches!(kind, KIND_KEY | KIND_ITEM);
        if !(KIND_KEY..=KIND_IDENTITY).contains(&kind) || (if slot { id >= K_MAX as u8 } else { id != 0 })
            || address >= WORDS as u16 || heads[..i].iter().any(|o| o.kind == kind && o.id == id)
        {
            return None;
        }
        heads[i] = Head { kind, id, addr: address, seq };
    }
    r.rest_zero()?;
    Some(Man { addr, seq: 0, a_rec: 0, retired, spare, wiped, n, heads })
}

/// Where something lies: where it was, or at this offset behind the set's first word.
#[derive(Clone, Copy)]
pub(crate) enum At {
    Keep(u16),
    InSet(u16),
}

fn resolve(at: At, start: usize) -> usize {
    match at {
        At::Keep(a) => usize::from(a),
        At::InSet(off) => start + usize::from(off),
    }
}

/// The manifest of a set about to be written.
#[derive(Clone, Copy)]
pub(crate) struct SetMan {
    pub retired: u8,
    pub spare: u8,
    /// Where the wiped record lies, when the manifest is a wipe's: behind the set's first word, whichever try writes it.
    pub wiped: Option<At>,
    pub n: usize,
    pub heads: [SetHead; MAX_HEADS],
}

#[derive(Clone, Copy)]
pub(crate) struct SetHead {
    pub kind: u8,
    pub id: u8,
    pub seq: u64,
    pub at: At,
}

pub(crate) fn put_manifest(w: &mut Writer, m: &SetMan, start: usize) -> Option<()> {
    w.u8(m.n as u8)?;
    w.u8(m.retired)?;
    w.u8(m.spare)?;
    w.u8(0)?;
    let wiped = match m.wiped {
        None => NO_ADDR,
        Some(at) => u16::try_from(resolve(at, start)).ok()?,
    };
    w.u16(wiped)?;
    w.bytes(&[0; 2])?;
    for h in m.heads[..m.n].iter() {
        let a = u16::try_from(resolve(h.at, start)).ok()?;
        w.u8(h.kind << 5 | h.id)?;
        w.u16(a)?;
        w.bytes(&h.seq.to_be_bytes()[3..])?;
    }
    Some(())
}

/// A record read whole.
#[derive(Clone, Copy)]
pub(crate) struct Raw {
    pub kind: u8,
    pub id: u8,
    pub words: usize,
    pub seq: u64,
    pub a_rec: u32,
    /// Its first word.
    pub at: usize,
    /// The word after it.
    pub end: usize,
}

/// A header word that reads blank is its own case (boot step 5: `Heads`, not damage).
pub(crate) enum Read {
    Blank,
    Broken,
    Complete(Raw),
}

pub(crate) fn be32(s: &[u8]) -> u32 {
    s.try_into().map(u32::from_be_bytes).unwrap_or(0)
}

pub(crate) fn be64(s: &[u8]) -> u64 {
    s.try_into().map(u64::from_be_bytes).unwrap_or(0)
}

/// What a boot scan finds, for the boot and a wipe.
pub(crate) struct ScanInfo {
    pub written: bool,
    pub unreadable: u32,
    pub manifest_look: u32,
    pub max_seq: u64,
    pub max_a_rec: u32,
    /// The complete manifest with the highest `seq`: its address, its `seq`, and whether it decodes.
    pub newest: Option<(usize, u64, bool)>,
    /// The readable identity record with the highest `seq`: its `seq` and its address.
    pub identity: Option<(u64, usize)>,
    pub complete_in: u8,
}

/// A scan in progress.
pub(crate) struct Scan {
    seg: usize,
    at: usize,
    pub info: ScanInfo,
}

impl Scan {
    pub fn new() -> Self {
        Self {
            seg: 0,
            at: 0,
            info: ScanInfo {
                written: false,
                unreadable: 0,
                manifest_look: 0,
                max_seq: 0,
                max_a_rec: 0,
                newest: None,
                identity: None,
                complete_in: 0,
            },
        }
    }
}

/// What `Tombstone::pubkey_hash` says: SHAKE256 of `P | root`, the first 32 bytes.
pub(crate) fn pubkey_hash(pk: &PublicKey) -> [u8; 32] {
    let mut h = [0; 32];
    keccak256::shake256(&[&pk.p, &pk.root], &mut h);
    h
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// Reads the record at `addr` into the buffer. Complete only if every word reads, kind and version are known, the
    /// length is one its kind allows, it ends inside its segment, both `seq` are equal and the CRC holds.
    pub(crate) fn read_record(&mut self, addr: usize) -> Read {
        if addr >= WORDS {
            return Read::Broken;
        }
        let Ok(h) = self.flash.read_word(addr) else { return Read::Broken };
        if h == BLANK {
            return Read::Blank;
        }
        let Some(head) = Header::parse(h) else { return Read::Broken };
        let end = addr + 2 + head.words;
        if end > (addr / SEG_WORDS + 1) * SEG_WORDS {
            return Read::Broken;
        }
        let body_end = 16 + 16 * head.words;
        self.buf[..16].copy_from_slice(&h);
        for (i, w) in self.buf[16..body_end].chunks_exact_mut(16).enumerate() {
            match self.flash.read_word(addr + 1 + i) {
                Ok(v) => w.copy_from_slice(&v),
                Err(_) => return Read::Broken,
            }
        }
        let Ok(fin) = self.flash.read_word(addr + 1 + head.words) else { return Read::Broken };
        self.buf[body_end..body_end + 16].copy_from_slice(&fin);
        let (seq, a_rec) = (be64(&fin[..8]), be32(&fin[8..12]));
        if seq != head.seq || be32(&fin[12..]) != crc32(&[&self.buf[..body_end + 12]]) {
            return Read::Broken;
        }
        Read::Complete(Raw { kind: head.kind, id: head.id, words: head.words, seq, a_rec, at: addr, end })
    }

    /// The body of the record last read, as the buffer holds it.
    pub(crate) fn body(&self, raw: &Raw) -> &[u8] {
        &self.buf[16..16 + 16 * raw.words]
    }

    pub(crate) fn read_manifest_body(&self, raw: &Raw, at: usize) -> Option<Man> {
        let mut man = get_manifest(&mut Reader::new(self.body(raw)), at, raw.words)?;
        (man.seq, man.a_rec) = (raw.seq, raw.a_rec);
        Some(man)
    }

    /// The manifest at `addr`, if it reads whole; the buffer then holds it.
    pub(crate) fn read_manifest(&mut self, addr: usize) -> Option<Man> {
        match self.read_record(addr) {
            Read::Complete(r) if r.kind == KIND_MANIFEST => self.read_manifest_body(&r, addr),
            _ => None,
        }
    }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// The boot scan: word by word over all four segments, jumping over complete records; an unreadable word is a written one.
    /// Gives the next complete record, `None` when the scan is over; what it learns along the way it keeps in `s`.
    pub(crate) fn scan_step(&mut self, s: &mut Scan) -> Option<Raw> {
        loop {
            if s.at >= (s.seg + 1) * SEG_WORDS {
                s.seg += 1;
                if s.seg >= SEGMENTS {
                    return None;
                }
                s.at = s.seg * SEG_WORDS;
            }
            let w = match self.flash.read_word(s.at) {
                Ok(w) => w,
                Err(_) => {
                    s.info.written = true;
                    s.info.unreadable += 1;
                    s.at += 1;
                    continue;
                }
            };
            if w == BLANK {
                s.at += 1;
                continue;
            }
            s.info.written = true;
            match self.read_record(s.at) {
                Read::Complete(raw) => {
                    let info = &mut s.info;
                    info.max_seq = info.max_seq.max(raw.seq);
                    info.max_a_rec = info.max_a_rec.max(raw.a_rec);
                    info.complete_in |= 1 << s.seg;
                    if raw.kind == KIND_MANIFEST && info.newest.is_none_or(|(_, seq, _)| raw.seq >= seq) {
                        info.newest = Some((raw.at, raw.seq, self.read_manifest_body(&raw, raw.at).is_some()));
                    }
                    if raw.kind == KIND_IDENTITY && get_identity(&mut Reader::new(self.body(&raw))).is_some()
                        && info.identity.is_none_or(|(seq, _)| raw.seq >= seq)
                    {
                        info.identity = Some((raw.seq, raw.at));
                    }
                    s.at = raw.end;
                    return Some(raw);
                }
                _ => {
                    // A word that reads as a manifest header without a complete manifest following.
                    if Header::parse(w).is_some_and(|h| h.kind == KIND_MANIFEST) {
                        s.info.manifest_look += 1;
                    }
                    s.at += 1;
                }
            }
        }
    }

    /// The whole scan, nothing visited.
    pub(crate) fn scan_all(&mut self) -> ScanInfo {
        let mut s = Scan::new();
        while self.scan_step(&mut s).is_some() {}
        s.info
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_round_trip(kind: u8, id: u8, body: &[u8]) {
        let mut buf = [0u8; BUFFER_BYTES];
        buf[16..16 + body.len()].copy_from_slice(body);
        let words = frame(&mut buf, kind, id, body.len(), 77, 5).unwrap();
        let head = Header::parse(buf[..16].try_into().unwrap()).unwrap();
        assert_eq!((head.kind, head.id, head.words, head.seq), (kind, id, words - 2, 77));
    }

    /// Every record type's frame carries what it says, and only lengths the kind allows.
    #[test]
    fn frames_round_trip() {
        frame_round_trip(KIND_KEY, 3, &[7; KEY_BODY]);
        frame_round_trip(KIND_ITEM, 3, &[7; ITEM_BODY]);
        frame_round_trip(KIND_BOARD, 0, &[7; BOARD_BODY]);
        frame_round_trip(KIND_WIPED, 0, &[7; WIPED_BODY]);
        frame_round_trip(KIND_DAMAGED, 3, &[1]);
        frame_round_trip(KIND_IDENTITY, 0, &[7; IDENTITY_FIXED + 100]);
        frame_round_trip(KIND_MANIFEST, 0, &[7; 8 + 8 * 4]);
        // Version 1 is the old image's: a record of that format is not readable as one of this.
        let mut old = [0u8; BUFFER_BYTES];
        old[16..16 + KEY_BODY].copy_from_slice(&[7; KEY_BODY]);
        frame(&mut old, KIND_KEY, 3, KEY_BODY, 77, 5).unwrap();
        old[1] = 1;
        assert!(Header::parse(old[..16].try_into().unwrap()).is_none());
        let mut buf = [0u8; BUFFER_BYTES];
        // One byte more than the blob may be long fits the words; the decoder refuses it.
        let mut w = Writer::new(&mut buf[16..]);
        put_identity(&mut w, &Identity { board_id: [1; 32], admin_hash: [2; 32], rdp_level: 2, generation: 3, a_hw: 4 }, &[7; IDENTITY_BLOB_MAX + 1]).unwrap();
        let words = frame(&mut buf, KIND_IDENTITY, 0, IDENTITY_FIXED + IDENTITY_BLOB_MAX + 1, 1, 1).unwrap();
        assert!(get_identity(&mut Reader::new(&buf[16..16 * (words - 2) + 16])).is_none());
        // KEY_BODY 424 bytes is 27 words; with header and final word the frame is 29. KEY_BODY-1 still pads to 27.
        assert_eq!(frame(&mut buf, KIND_KEY, 0, KEY_BODY - 1, 1, 1), Some(29));
        // One byte less than the body: the decoder runs short of fields.
        let mut w = Writer::new(&mut buf[16..]);
        w.bytes(&[7; KEY_BODY - 1]).unwrap();
        let words = frame(&mut buf, KIND_KEY, 0, KEY_BODY - 1, 1, 1).unwrap();
        assert!(get_key(&mut Reader::new(&buf[16..16 * (words - 2) + 16])).is_none());
        let mut heads = [SetHead { kind: 0, id: 0, seq: 0, at: At::Keep(0) }; MAX_HEADS];
        heads[0] = SetHead { kind: KIND_BOARD, id: 0, seq: 5, at: At::InSet(0) };
        heads[1] = SetHead { kind: KIND_IDENTITY, id: 0, seq: 5, at: At::InSet(13) };
        let man = SetMan { retired: 0, spare: 1, wiped: None, n: 2, heads };
        let mut w = Writer::new(&mut buf[16..]);
        put_manifest(&mut w, &man, 400).unwrap();
        let words = frame(&mut buf, KIND_MANIFEST, 0, 8 + 8 * 2, 5, 1).unwrap();
        let body = &buf[16..16 * (words - 2) + 16];
        let m = get_manifest(&mut Reader::new(body), 400, words - 2).unwrap();
        assert_eq!((m.n, m.spare, m.heads[0].addr, m.heads[1].addr, m.heads[1].kind), (2, 1, 400, 413, KIND_IDENTITY));
        // A length that doesn't match the number of heads makes it unreadable.
        assert!(get_manifest(&mut Reader::new(body), 400, words - 1).is_none());
        let mut w = Writer::new(&mut buf[16..]);
        heads[1].kind = KIND_MANIFEST;
        put_manifest(&mut w, &SetMan { heads, ..man }, 400).unwrap();
        let words = frame(&mut buf, KIND_MANIFEST, 0, 8 + 8 * 2, 5, 1).unwrap();
        // An entry of a kind no head has makes it unreadable.
        assert!(get_manifest(&mut Reader::new(&buf[16..16 * (words - 2) + 16]), 400, words - 2).is_none());
    }
}
