//! The wipe, the one write a frozen board makes (§6.6).
use crate::codec::*;
use crate::commit::max_marks;
use crate::format::*;
use crate::write::*;
use crate::*;

/// A pubkey hash seen in the store, with what ranks it against the other 63.
#[derive(Clone, Copy)]
struct Rank {
    hash: [u8; 32],
    s_in: u64,
    named: bool,
}

fn rank(e: &Rank) -> (bool, u64) {
    (e.named, e.s_in)
}

/// The `K_TOMB` hashes that stay: one found only in records that no complete manifest names goes first, then the one with
/// the lowest `s_in`.
#[derive(Clone, Copy)]
struct Ranks {
    entries: [Option<Rank>; K_TOMB],
}

impl Ranks {
    fn note(&mut self, hash: &[u8; 32], s_in: u64, named: bool) {
        if let Some(e) = self.entries.iter_mut().flatten().find(|e| e.hash == *hash) {
            e.s_in = e.s_in.max(s_in);
            e.named |= named;
            return;
        }
        let new = Rank { hash: *hash, s_in, named };
        let mut worst = None;
        for (i, e) in self.entries.iter_mut().enumerate() {
            match e {
                None => {
                    *e = Some(new);
                    return;
                }
                Some(e) => {
                    if worst.is_none_or(|(_, r)| rank(e) < r) {
                        worst = Some((i, rank(e)));
                    }
                }
            }
        }
        if let Some((i, r)) = worst {
            if r < rank(&new) {
                self.entries[i] = Some(new);
            }
        }
    }
}

type Tombs = [Option<Tombstone>; K_TOMB];

/// Raises `t`'s floors and `s_in` to the maximum with `next_leaf`, `marks` and `s_in`.
fn raise(t: &mut Tombstone, next_leaf: u32, marks: &Marks, s_in: u64) {
    t.s_in = t.s_in.max(s_in);
    t.next_leaf = t.next_leaf.max(next_leaf);
    t.marks = max_marks(&t.marks, marks);
}

fn tomb_of<'a>(tombs: &'a mut Tombs, hash: &[u8; 32]) -> Option<&'a mut Tombstone> {
    tombs.iter_mut().flatten().find(|t| t.pubkey_hash == *hash)
}

fn zero_heads() -> [SetHead; MAX_HEADS] {
    [SetHead { kind: 0, id: 0, seq: 0, at: At::Keep(0) }; MAX_HEADS]
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// The identity record, read again now.
    fn read_identity(&mut self) -> Option<Identity> {
        if self.identity.is_none() || self.identity_at >= WORDS {
            return None;
        }
        match self.read_record(self.identity_at) {
            Read::Complete(r) if r.kind == KIND_IDENTITY => get_identity(&mut Reader::new(self.body(&r))).map(|(i, _)| i),
            _ => None,
        }
    }

    /// Whether the heads can give the tombstones: `Last` != 0, and R's manifest and all it names read whole.
    fn heads_usable(&mut self) -> Option<Man> {
        let last = self.regs.get(Register::Last);
        if last == 0 || last as usize > WORDS {
            return None;
        }
        let r = self.read_manifest(last as usize - 1)?;
        for h in r.heads[..r.n].iter() {
            if self.head_whole(h).is_none() {
                return None;
            }
        }
        if r.wiped != NO_ADDR {
            self.read_wiped(r.wiped, r.seq)?;
        }
        Some(r)
    }

    /// From the heads: the tombstones of the board record at the address the manifest names, decoded now (a wiped
    /// record's as they stand when R is one), every key's floors at their maximum into the tombstone that names its
    /// slot; one damaged key raises them all to the maximum over all complete key records with its hash. `None` when
    /// the board or the wiped record doesn't decode: then only a scan will do.
    fn heads_tombstones(&mut self) -> Res<Option<(ScanInfo, Tombs)>> {
        let last = self.regs.get(Register::Last);
        if last == 0 || last as usize > WORDS {
            return Ok(None);
        }
        let Some(r) = self.read_manifest(last as usize - 1) else { return Ok(None) };
        let mut tombs = match r.wiped {
            NO_ADDR => match r.head(KIND_BOARD, 0).copied() {
                Some(h) => match &self.read_record(usize::from(h.addr)) {
                    Read::Complete(raw) if raw.kind == KIND_BOARD => match get_board(&mut Reader::new(self.body(raw))) {
                        Some(b) => b.tombstones,
                        None => return Ok(None),
                    },
                    _ => return Ok(None),
                },
                None => return Ok(None),
            },
            at => self.read_wiped(at, r.seq).ok_or_else(|| self.freeze(Freeze::Damage))?.tombstones,
        };
        let mut damaged = false;
        for slot in 0..K_MAX {
            // Which slots are taken says the manifest just read, not RAM: a boot that couldn't read it left all of them empty.
            let Some(h) = r.head(KIND_KEY, slot as u8) else { continue };
            let read = if usize::from(h.addr) < WORDS { self.read_record(usize::from(h.addr)) } else { Read::Broken };
            let rec = match &read {
                Read::Complete(x) if x.kind == KIND_KEY && x.id == slot as u8 => get_key(&mut Reader::new(self.body(x))),
                _ => None,
            };
            match rec {
                Some((_, s_in, rec)) => {
                    if let Some(t) = tombs.iter_mut().flatten().find(|t| t.slot == Some(slot as u8)) {
                        raise(t, rec.next_leaf, &rec.marks, s_in);
                    }
                }
                None => damaged = true,
            }
        }
        let info = if damaged { self.raise_from_scan(&mut tombs, false) } else { self.scan_all() };
        for t in tombs.iter_mut().flatten() {
            t.slot = None;
        }
        Ok(Some((info, tombs)))
    }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// Raises the tombstones from every complete record in the store: key records and kept floors always, board and
    /// wiped records when `all`; each field at its maximum, `s_in` too.
    fn raise_from_scan(&mut self, tombs: &mut Tombs, all: bool) -> ScanInfo {
        let mut s = Scan::new();
        while let Some(raw) = self.scan_step(&mut s) {
            let (body, tombs) = (self.body(&raw), &mut *tombs);
            match raw.kind {
                KIND_KEY => {
                    if let Some((hash, s_in, rec)) = get_key(&mut Reader::new(body)) {
                        if let Some(t) = tomb_of(tombs, &hash) {
                            raise(t, rec.next_leaf, &rec.marks, s_in);
                        }
                    }
                }
                // The kept floors of a complete kind 7 record count like a key record's.
                KIND_DAMAGED => {
                    if let Some((true, Some(f))) = get_damaged(&mut Reader::new(body), raw.words) {
                        if let Some(t) = tomb_of(tombs, &f.hash) {
                            raise(t, f.next_leaf, &f.marks, 0);
                        }
                    }
                }
                k if all && matches!(k, KIND_BOARD | KIND_WIPED) => {
                    let ts = if k == KIND_BOARD { get_board(&mut Reader::new(body)).map(|b| b.tombstones) } else { get_wiped(&mut Reader::new(body)).map(|w| w.tombstones) };
                    if let Some(ts) = ts {
                        for t in ts.into_iter().flatten() {
                            if let Some(x) = tomb_of(tombs, &t.pubkey_hash) {
                                raise(x, t.next_leaf, &t.marks, t.s_in);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        s.info
    }

    /// From a scan, when the heads can't be trusted: which hashes stay, then their maxima in a second scan, so that a
    /// dropped one can't come back with lower floors. No tombstone of a wiped record names a slot.
    fn scan_tombstones(&mut self) -> Res<(ScanInfo, Tombs)> {
        // Which records a complete manifest names: its heads, and the wiped record it names.
        let mut named = [0u64; WORDS / 64];
        let mut s = Scan::new();
        while let Some(raw) = self.scan_step(&mut s) {
            if let Some(m) = (raw.kind == KIND_MANIFEST).then(|| self.read_manifest_body(&raw, raw.at)).flatten() {
                let ats = m.heads[..m.n].iter().map(|h| usize::from(h.addr)).chain((m.wiped != NO_ADDR).then(|| usize::from(m.wiped)));
                for a in ats {
                    named[a / 64] |= 1 << (a % 64);
                }
            }
        }
        // The hashes and their ranks; a hash found only in kept floors gets `s_in` 1.
        let mut ranks = Ranks { entries: [None; K_TOMB] };
        let mut s = Scan::new();
        while let Some(raw) = self.scan_step(&mut s) {
            let named_here = named[raw.at / 64] >> (raw.at % 64) & 1 == 1;
            let body = self.body(&raw);
            match raw.kind {
                KIND_KEY => {
                    if let Some((hash, s_in, _)) = get_key(&mut Reader::new(body)) {
                        ranks.note(&hash, s_in, named_here);
                    }
                }
                KIND_DAMAGED => {
                    if let Some((true, Some(f))) = get_damaged(&mut Reader::new(body), raw.words) {
                        ranks.note(&f.hash, 1, named_here);
                    }
                }
                KIND_BOARD | KIND_WIPED => {
                    let ts = if raw.kind == KIND_BOARD {
                        get_board(&mut Reader::new(body)).map(|b| b.tombstones)
                    } else {
                        get_wiped(&mut Reader::new(body)).map(|w| w.tombstones)
                    };
                    if let Some(ts) = ts {
                        for t in ts.into_iter().flatten() {
                            ranks.note(&t.pubkey_hash, t.s_in, named_here);
                        }
                    }
                }
                _ => {}
            }
        }
        // Those that stay; their maxima in a second scan.
        let mut tombs: Tombs = [None; K_TOMB];
        for (slot, e) in ranks.entries.iter().enumerate() {
            if let Some(e) = e {
                tombs[slot] = Some(Tombstone { pubkey_hash: e.hash, s_in: e.s_in, slot: None, next_leaf: 0, marks: Marks::default() });
            }
        }
        let info = if tombs.iter().any(|t| t.is_some()) { self.raise_from_scan(&mut tombs, true) } else { s.info };
        Ok((info, tombs))
    }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// One wiped record and its manifest into the spare (or another segment), then the bumps to `T`, then every other
    /// segment's erase. `Ok` once `live == T`, whatever the erases do.
    pub(crate) fn wipe_impl(&mut self, next_admin: &[u8; 32]) -> Res<()> {
        if !matches!(self.state, BoardState::Ready | BoardState::Frozen(_)) {
            return Err(CommitError::State(self.state));
        }
        // No readable identity record: nobody could have verified the order, and `G` would be a guess.
        let Some(identity) = self.read_identity() else { return Err(CommitError::State(self.state)) };
        // 1. Unknown segments are `used` from now on: nothing writes into them before their erase.
        for s in 0..SEGMENTS {
            if self.seg_state(s) == SEG_UNKNOWN {
                self.set_seg(s, SEG_USED)?;
            }
        }
        // From the heads if the board is `Ready`, or frozen with `Last` != 0 and all it names reading well.
        let (info, tombs) = if self.state == BoardState::Ready || self.heads_usable().is_some() {
            match self.heads_tombstones()? {
                Some(found) => found,
                None => self.scan_tombstones()?,
            }
        } else {
            self.scan_tombstones()?
        };
        // 2. `T` and `seq` one per damaged word above the highest seen.
        let a_hw = identity.a_hw.max(info.max_a_rec);
        let d = 1 + u64::from(info.unreadable) + u64::from(info.manifest_look);
        let t = (O.max(a_hw).max(self.live()) as u64).saturating_add(1 + d);
        let seq = info.max_seq.saturating_add(1).saturating_add(d);
        if t >= u32::MAX as u64 || seq >= SEQ_MAX {
            return Err(CommitError::CounterWorn);
        }
        let t = t as u32;
        // 3. The spare; else another segment: first any `Segments` calls erased, then one without any complete record,
        // then any that holds neither the word `Last` names nor the identity record nor R.
        let last = self.regs.get(Register::Last);
        let named_seg = (last != 0).then(|| (last as usize - 1) / SEG_WORDS);
        let r_seg = self.man.map(|m| m.seg());
        let id_seg = self.identity_at / SEG_WORDS;
        let clear = |s: usize| Some(s) != r_seg && Some(s) != named_seg && s != id_seg;
        let spare = self.man.map_or(NO_SEG, |m| m.spare);
        let target = (spare < SEGMENTS as u8 && clear(usize::from(spare)))
            .then_some(usize::from(spare))
            .or_else(|| (0..SEGMENTS).find(|&s| clear(s) && self.seg_state(s) == SEG_ERASED))
            .or_else(|| (0..SEGMENTS).find(|&s| clear(s) && info.complete_in >> s & 1 == 0))
            .or_else(|| (0..SEGMENTS).find(|&s| clear(s)));
        let Some(seg) = target else { return Err(CommitError::RetryLater) };
        // Whatever its value, it is erased now: a wipe cut there before left it `erasing`.
        if self.seg_state(seg) != SEG_ERASED && !self.erase_segment(seg)? {
            return Err(CommitError::RetryLater);
        }
        let wiped = Wiped { next_admin: *next_admin, tombstones: tombs, generation: identity.generation, a_hw: t };
        let retired = self.man.map_or(0, |m| m.retired) & !(1 << seg);
        let man = SetMan { retired, spare: NO_SEG, wiped: Some(At::InSet(0)), n: 0, heads: zero_heads() };
        let parts = [Part::Wiped(&wiped), Part::Manifest(&man)];
        let (at, _) = self.write_set(&parts, seq, t, Where::Wipe(seg))?;
        self.man = Some(self.man_from_buffer(at).ok_or(CommitError::Flash)?);
        self.keys = [KeyRecord::new(0); K_MAX];
        self.key_slot = [Slot::Empty; K_MAX];
        self.items = [zero_item(); K_MAX];
        self.item_slot = [Slot::Empty; K_MAX];
        self.board_slot = Slot::Empty;
        // 4. Bump one by one until `live == T`; a wrong bump: `CounterFault`, whatever froze the board before.
        while self.live() < t {
            let next = self.live().checked_add(1).ok_or_else(|| self.fault())?;
            if self.bump_checked(next).is_err() {
                return Err(self.fault());
            }
        }
        // The state first: a register fault in an erase must not be covered by it.
        self.state = BoardState::AwaitProvisioning;
        self.next_admin = Some(*next_admin);
        self.erase_all_but(seg);
        Ok(())
    }
}
