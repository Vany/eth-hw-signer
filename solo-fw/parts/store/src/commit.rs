//! A commit (§6.6), and compaction (§6.5), which a commit may need first.
use crate::codec::*;
use crate::format::*;
use crate::write::*;
use crate::*;
use solo_api::records::entry_ok;

/// The five marks, each at its maximum.
pub(crate) fn max_marks(a: &Marks, b: &Marks) -> Marks {
    Marks {
        block_slot_next: a.block_slot_next.max(b.block_slot_next),
        att_target_next: a.att_target_next.max(b.att_target_next),
        att_source_min: a.att_source_min.max(b.att_source_min),
        prefs_slot_next: a.prefs_slot_next.max(b.prefs_slot_next),
        ptc_slot_next: a.ptc_slot_next.max(b.ptc_slot_next),
    }
}

/// The fields of a key record that only rise: the maximum of what is stored and what the caller passes.
fn merge(stored: &KeyRecord, new: &KeyRecord) -> KeyRecord {
    let mut rec = *new;
    rec.next_leaf = stored.next_leaf.max(new.next_leaf);
    rec.anomalies = stored.anomalies.max(new.anomalies);
    rec.anomaly_base = stored.anomaly_base.max(new.anomaly_base);
    rec.marks = max_marks(&stored.marks, &new.marks);
    rec
}

/// `Active` with `F` or more anomalies past the base: a freeze that a commit, a start or a new key must not lift.
fn thawed(record: &KeyRecord) -> bool {
    record.phase == Phase::Active && record.anomalies.saturating_sub(record.anomaly_base) >= F
}

/// What `commit_key` lets a record change: not into or out of `Cold`, nor to an end phase, nor `Active` with `F`
/// or more anomalies past the base; the fee and the entry by rule.
fn value_ok(stored: &KeyRecord, new: &KeyRecord) -> bool {
    let phase = (stored.phase == Phase::Cold) == (new.phase == Phase::Cold) && !matches!(new.phase, Phase::Retired | Phase::FrozenDamage);
    phase && !thawed(new) && fee_ok(stored, new) && entry_ok(stored, new)
}

/// The key record read back from the flash, against the stored one and the caller's: exactly their merge, and allowed
/// by itself. Asked before `Last` names it, so a merged copy that went wrong in RAM never counts.
pub(crate) fn follows(stored: &KeyRecord, new: &KeyRecord, back: &KeyRecord) -> bool {
    *back == merge(stored, new) && value_ok(stored, back)
}

/// Raises kept floors to the maximum with others of the same hash.
fn raise_floors(into: &mut Option<Floors>, f: &Floors) {
    match into {
        None => *into = Some(*f),
        Some(t) => {
            t.next_leaf = t.next_leaf.max(f.next_leaf);
            t.marks = max_marks(&t.marks, &f.marks);
        }
    }
}

/// `fee_at` never falls, and `fee` changes only when it rises.
fn fee_ok(stored: &KeyRecord, new: &KeyRecord) -> bool {
    new.fee_at >= stored.fee_at && (new.fee == stored.fee || new.fee_at > stored.fee_at)
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// R, the newest manifest: a commit finds it, since `Last` names it.
    pub(crate) fn r(&self) -> Res<Man> {
        self.man.ok_or_else(|| CommitError::State(BoardState::Frozen(Freeze::CounterLost)))
    }

    /// `State` unless `Ready`. `CounterWorn` at `ANCHOR_END`, unless `worn_ok` (a `release` works there too, with
    /// the compaction it needs: worn only when `live + 3` doesn't fit a u32).
    fn precheck(&self, worn_ok: bool) -> Res<()> {
        let live = self.live();
        let worn = live.checked_add(3).is_none() || (!worn_ok && live >= ANCHOR_END);
        if self.state != BoardState::Ready {
            Err(CommitError::State(self.state))
        } else if worn {
            Err(CommitError::CounterWorn)
        } else {
            Ok(())
        }
    }

    /// Whether the slot's key can be committed to: both its records read.
    fn held(&self, slot: usize) -> bool {
        self.key_slot[slot] == Slot::Ok && self.item_slot[slot] == Slot::Ok
    }

    /// The boot check again: reading R for `Last` != 0 and steps 3 to 5, against the registers, the counter and
    /// the flash as they are now. Anything but "accept" freezes; a damaged key is marked and the call goes on.
    fn boot_check(&mut self) -> Res<()> {
        let last = self.regs.get(Register::Last);
        if last == 0 {
            return Err(self.freeze(Freeze::CounterLost));
        }
        let Some(r) = self.read_manifest(last as usize - 1) else {
            let info = self.scan_all();
            self.no_manifest(&info);
            return Err(CommitError::State(self.state));
        };
        let live = self.live();
        if live < O || r.a_rec as u64 > live as u64 + 1 {
            return Err(self.freeze(Freeze::CounterLost));
        }
        if r.a_rec < live {
            return Err(self.freeze(Freeze::OldStore));
        }
        if r.a_rec as u64 == live as u64 + 1 {
            self.bump_checked(r.a_rec)?;
        }
        for h in r.heads[..r.n].iter() {
            self.check_head(h)?;
        }
        for slot in 0..K_MAX {
            if self.key_slot[slot] == Slot::Ok && self.item_slot[slot] == Slot::Damaged {
                self.keys[slot].phase = Phase::FrozenDamage;
            }
        }
        Ok(())
    }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// Compaction first if the segment has no room for this set twice (the second try), or if `Next` is in another
    /// segment than `Last` (a cut compaction: where the old segment's log ended is no longer known, so it takes no more
    /// writes).
    fn make_room(&mut self, set: usize, worn_ok: bool) -> Res<()> {
        let (seg, off) = self.next_pos();
        let state = self.seg_state(seg);
        let cut = self.man.is_some_and(|m| m.seg() != seg);
        let off = if state == SEG_ERASED { 0 } else { off };
        if cut || !matches!(state, SEG_ERASED | SEG_USED) || off + 2 * set > SEG_WORDS {
            self.compact(set, worn_ok)?;
        }
        Ok(())
    }

    fn next_seq(&self) -> Res<u64> {
        match self.r()?.seq.checked_add(1) {
            Some(seq) if seq < SEQ_MAX => Ok(seq),
            _ => Err(CommitError::CounterWorn),
        }
    }

    /// `A_rec = live + 1`, under `ANCHOR_END` unless `worn_ok` (a `release`, for which `precheck` left room for every bump).
    pub(crate) fn next_a_rec(&self, worn_ok: bool) -> Res<u32> {
        let live = self.live();
        live.checked_add(1).filter(|_| worn_ok || live < ANCHOR_END).ok_or(CommitError::CounterWorn)
    }

    /// The key record as the buffer holds it after the write.
    pub(crate) fn decode_key_from_buffer(&self) -> Option<KeyRecord> {
        get_key(&mut Reader::new(self.body_in_buffer()?)).map(|(_, _, rec)| rec)
    }

    /// Step 4 for a key record: the stored one again, from its address, with the hash and `s_in` it carries.
    fn read_stored_key(&mut self, slot: usize) -> Res<([u8; 32], u64, KeyRecord)> {
        let read = match self.r()?.head(KIND_KEY, slot as u8) {
            Some(h) if usize::from(h.addr) < WORDS => self.read_record(usize::from(h.addr)),
            _ => return Err(self.mark_key(slot)),
        };
        match &read {
            Read::Complete(raw) if raw.kind == KIND_KEY && raw.id == slot as u8 => match get_key(&mut Reader::new(self.body(raw))) {
                Some(k) => Ok(k),
                None => Err(self.mark_key(slot)),
            },
            _ => Err(self.mark_key(slot)),
        }
    }

    /// The key is damaged: marked so in RAM, never written in place of the record.
    pub(crate) fn mark_key(&mut self, slot: usize) -> CommitError {
        self.key_slot[slot] = Slot::Damaged;
        self.keys[slot] = KeyRecord::new(0);
        self.keys[slot].phase = Phase::FrozenDamage;
        CommitError::Value
    }

    /// Step 4 for a set with a board record: the stored one again, from its address; what doesn't read is `Damage`.
    fn read_stored_board(&mut self) -> Res<BoardRecord> {
        let read = match self.r()?.head(KIND_BOARD, 0) {
            Some(h) if usize::from(h.addr) < WORDS => self.read_record(usize::from(h.addr)),
            _ => return Err(self.freeze(Freeze::Damage)),
        };
        match &read {
            Read::Complete(raw) if raw.kind == KIND_BOARD => match get_board(&mut Reader::new(self.body(raw))) {
                Some(b) => Ok(b),
                None => Err(self.freeze(Freeze::Damage)),
            },
            _ => Err(self.freeze(Freeze::Damage)),
        }
    }

    /// The first free place among the tombstones, unless the public key already has one.
    fn free_tombstone(&self, board: &BoardRecord, hash: &[u8; 32]) -> Option<usize> {
        let has = board.tombstones.iter().flatten().any(|t| t.pubkey_hash == *hash);
        (!has).then(|| board.tombstones.iter().position(|t| t.is_none())).flatten()
    }

    /// The slot the tombstone with this hash names.
    fn slot_of_tomb(&self, hash: &[u8; 32]) -> Option<usize> {
        self.board.tombstones.iter().flatten().find(|t| t.pubkey_hash == *hash).and_then(|t| t.slot).map(usize::from)
    }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// One set of a key record and the manifest; gives the record as read back from the flash.
    pub(crate) fn commit_key_impl(&mut self, key: KeyId, record: &KeyRecord) -> Res<KeyRecord> {
        self.precheck(false)?;
        self.pace()?;
        let slot = usize::from(key);
        if slot >= K_MAX || matches!(record.phase, Phase::Retired | Phase::FrozenDamage) {
            return Err(CommitError::Value);
        }
        self.boot_check()?;
        if !self.held(slot) {
            return Err(CommitError::Value);
        }
        let room = self.make_room(4 + words_of(KEY_BODY) + words_of(8 + 8 * self.r()?.n), false);
        self.starved |= room == Err(CommitError::RetryLater);
        room?;
        // Step 4: the stored one again; a record that doesn't read now is damage, never the RAM copy instead.
        let (hash, s_in, stored) = self.read_stored_key(slot)?;
        if !self.held(slot) || !value_ok(&stored, record) {
            return Err(CommitError::Value);
        }
        let merged = merge(&stored, record);
        // The merge can lift a freeze the caller's copy did not show: refuse before any word, register or bump.
        if !value_ok(&stored, &merged) {
            return Err(CommitError::Value);
        }
        #[cfg(test)]
        let mut merged = merged;
        #[cfg(test)]
        if let Some(change) = tests::MANGLE.with(std::cell::Cell::get) {
            change(&mut merged);
        }
        let (seq, a_rec) = (self.next_seq()?, self.next_a_rec(false)?);
        let r = self.r()?;
        let part = Part::Key { id: key, hash, s_in, rec: &merged, from: Some((&stored, record)) };
        let man = self.new_manifest(&[(KIND_KEY, key, 0, seq)], &[], r.retired, r.spare);
        let (at, _) = self.write_set(&[part, Part::Manifest(&man)], seq, a_rec, Where::Log)?;
        self.bump_checked(a_rec)?;
        self.man = Some(self.man_from_buffer(at).ok_or(CommitError::Flash)?);
        self.materialize(&part, seq, a_rec, 0);
        let rec = self.decode_key_from_buffer().ok_or(CommitError::Flash)?;
        self.keys[slot] = rec;
        self.key_slot[slot] = Slot::Ok;
        Ok(rec)
    }

    /// Item, first record and the board record with a new tombstone (`s_in` = this `seq`, the slot, floors = those
    /// of the record passed in) in one set; the slot's ceiling is the one given, whatever stood there.
    pub(crate) fn commit_new_key_impl(&mut self, key: KeyId, item: &KeyItem, record: &KeyRecord, ceiling: u64) -> Res<()> {
        self.precheck(false)?;
        self.pace()?;
        let slot = usize::from(key);
        let hash = pubkey_hash(&item.pubkey);
        let empty = slot < K_MAX && self.key_slot[slot] == Slot::Empty && self.item_slot[slot] == Slot::Empty;
        // The public key has a tombstone, or `K_TOMB` tombstones exist.
        if !empty || matches!(record.phase, Phase::Retired | Phase::FrozenDamage) || thawed(record) || self.free_tombstone(&self.board, &hash).is_none() {
            return Err(CommitError::Value);
        }
        self.boot_check()?;
        let heads = self.r()?.n + 2;
        let set = 8 + words_of(KEY_BODY) + words_of(ITEM_BODY) + words_of(BOARD_BODY) + words_of(8 + 8 * heads);
        self.make_room(set, false)?;
        let mut board = self.read_stored_board()?;
        let Some(free) = self.free_tombstone(&board, &hash) else { return Err(CommitError::Value) };
        let (seq, a_rec) = (self.next_seq()?, self.next_a_rec(false)?);
        let r = self.r()?;
        board.tombstones[free] = Some(Tombstone { pubkey_hash: hash, s_in: seq, slot: Some(key), next_leaf: record.next_leaf, marks: record.marks });
        board.ceilings[slot] = ceiling;
        let (key_at, board_at) = (2 + words_of(ITEM_BODY), 4 + words_of(ITEM_BODY) + words_of(KEY_BODY));
        let changes = [(KIND_ITEM, key, 0, seq), (KIND_KEY, key, key_at as u16, seq), (KIND_BOARD, 0, board_at as u16, seq)];
        let man = self.new_manifest(&changes, &[], r.retired, r.spare);
        let parts = [
            Part::Item { id: key, item },
            Part::Key { id: key, hash, s_in: seq, rec: record, from: None },
            Part::Board(&board),
            Part::Manifest(&man),
        ];
        let (at, start) = self.write_set(&parts, seq, a_rec, Where::Log)?;
        self.bump_checked(a_rec)?;
        self.man = Some(self.man_from_buffer(at).ok_or(CommitError::Flash)?);
        // Only now do the RAM copies change, from the bytes the flash was compared with.
        self.materialize(&parts[0], seq, a_rec, start);
        let decoded_item = get_item(&mut Reader::new(self.body_in_buffer().ok_or(CommitError::Flash)?)).ok_or(CommitError::Flash)?;
        self.materialize(&parts[1], seq, a_rec, start);
        let rec = self.decode_key_from_buffer().ok_or(CommitError::Flash)?;
        self.materialize(&parts[2], seq, a_rec, start);
        let decoded_board = self.decode_board_from_buffer().ok_or(CommitError::Flash)?;
        self.items[slot] = decoded_item;
        self.keys[slot] = rec;
        self.item_slot[slot] = Slot::Ok;
        self.key_slot[slot] = Slot::Ok;
        self.board = decoded_board;
        self.board_slot = Slot::Ok;
        Ok(())
    }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// The board record as the buffer holds it after the write.
    fn decode_board_from_buffer(&self) -> Option<BoardRecord> {
        get_board(&mut Reader::new(self.body_in_buffer()?))
    }

    /// A cold copy starts. Key record and board record in one set: the tombstone gets a new `s_in`, the record's
    /// marks and the slot's ceiling; its `next_leaf` is the item's `lo`, or this board's own floor in that range.
    pub(crate) fn commit_start_impl(&mut self, key: KeyId, record: &KeyRecord, ceiling: u64) -> Res<KeyRecord> {
        self.precheck(false)?;
        self.pace()?;
        let slot = usize::from(key);
        if slot >= K_MAX || matches!(record.phase, Phase::Retired | Phase::FrozenDamage) {
            return Err(CommitError::Value);
        }
        self.boot_check()?;
        if !self.held(slot) {
            return Err(CommitError::Value);
        }
        self.make_room(6 + words_of(KEY_BODY) + words_of(BOARD_BODY) + words_of(8 + 8 * self.r()?.n), false)?;
        let (hash, _old_s_in, stored) = self.read_stored_key(slot)?;
        // The compaction may have found this key's item damaged.
        if !self.held(slot) {
            return Err(CommitError::Value);
        }
        let mut board = self.read_stored_board()?;
        let tomb = board.tombstones.iter().flatten().find(|t| t.slot == Some(key)).copied();
        let Some(mut tomb) = tomb else { return Err(CommitError::Value) };
        // `Value` unless the stored phase is `Cold` and the new one `Active`.
        if stored.phase != Phase::Cold || record.phase != Phase::Active || !fee_ok(&stored, record) {
            return Err(CommitError::Value);
        }
        // This board signed in this very range before: its own floor counts, and at `hi` every leaf is used.
        let own = tomb.next_leaf;
        let LeafRange { lo, hi } = self.items[slot].range;
        let next_leaf = if lo < own && own as u64 <= hi {
            if own as u64 == hi {
                return Err(CommitError::Value);
            }
            own
        } else {
            lo
        };
        let (seq, a_rec) = (self.next_seq()?, self.next_a_rec(false)?);
        let r = self.r()?;
        let mut rec = *record;
        rec.marks = max_marks(&max_marks(&record.marks, &stored.marks), &tomb.marks);
        rec.anomalies = stored.anomalies.max(record.anomalies);
        rec.anomaly_base = stored.anomaly_base.max(record.anomaly_base);
        // A start never lifts a freeze: `F` or more past the base, the key comes back frozen.
        if thawed(&rec) {
            rec.phase = Phase::FrozenAnomaly;
        }
        rec.next_leaf = next_leaf;
        tomb.marks = rec.marks;
        tomb.next_leaf = tomb.next_leaf.max(next_leaf);
        tomb.s_in = seq;
        if let Some(t) = board.tombstones.iter_mut().flatten().find(|t| t.slot == Some(key)) {
            *t = tomb;
        }
        board.ceilings[slot] = ceiling;
        let board_at = 2 + words_of(KEY_BODY);
        let changes = [(KIND_KEY, key, 0, seq), (KIND_BOARD, 0, board_at as u16, seq)];
        let man = self.new_manifest(&changes, &[], r.retired, r.spare);
        let parts = [Part::Key { id: key, hash, s_in: seq, rec: &rec, from: None }, Part::Board(&board), Part::Manifest(&man)];
        let (at, start) = self.write_set(&parts, seq, a_rec, Where::Log)?;
        self.bump_checked(a_rec)?;
        self.man = Some(self.man_from_buffer(at).ok_or(CommitError::Flash)?);
        self.materialize(&parts[0], seq, a_rec, start);
        let decoded = self.decode_key_from_buffer().ok_or(CommitError::Flash)?;
        self.materialize(&parts[1], seq, a_rec, start);
        let decoded_board = self.decode_board_from_buffer().ok_or(CommitError::Flash)?;
        self.keys[slot] = decoded;
        self.board = decoded_board;
        Ok(decoded)
    }

    /// Empties a key's slot in any phase, a damaged one too; the key is named by the hash of its tombstone, which
    /// stays without its slot, raised to the floors gathered before any compaction could erase them.
    pub(crate) fn release_impl(&mut self, hash: &[u8; 32]) -> Res<()> {
        self.precheck(true)?;
        self.pace()?;
        self.slot_of_tomb(hash).ok_or(CommitError::Value)?;
        self.boot_check()?;
        let Some(slot) = self.slot_of_tomb(hash) else { return Err(CommitError::Value) };
        let floors = self.release_floors(hash, slot);
        let heads = self.r()?.n.saturating_sub(2);
        self.make_room(4 + words_of(BOARD_BODY) + words_of(8 + 8 * heads), true)?;
        let mut board = self.read_stored_board()?;
        let Some(tomb) = board.tombstones.iter_mut().flatten().find(|t| t.pubkey_hash == *hash && t.slot.is_some()) else { return Err(CommitError::Value) };
        if let Some(f) = &floors {
            tomb.next_leaf = tomb.next_leaf.max(f.next_leaf);
            tomb.marks = max_marks(&tomb.marks, &f.marks);
        }
        tomb.slot = None;
        board.ceilings[slot] = 0;
        let (seq, a_rec) = (self.next_seq()?, self.next_a_rec(true)?);
        let r = self.r()?;
        let without = [(KIND_KEY, slot as u8), (KIND_ITEM, slot as u8)];
        let man = self.new_manifest(&[(KIND_BOARD, 0, 0, seq)], &without, r.retired, r.spare);
        let parts = [Part::Board(&board), Part::Manifest(&man)];
        let (at, start) = self.write_set(&parts, seq, a_rec, Where::Log)?;
        self.bump_checked(a_rec)?;
        self.man = Some(self.man_from_buffer(at).ok_or(CommitError::Flash)?);
        self.materialize(&parts[0], seq, a_rec, start);
        self.board = self.decode_board_from_buffer().ok_or(CommitError::Flash)?;
        self.keys[slot] = KeyRecord::new(0);
        self.key_slot[slot] = Slot::Empty;
        self.item_slot[slot] = Slot::Empty;
        Ok(())
    }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// The board record with the stored tombstones; a slot's ceiling may not fall.
    pub(crate) fn commit_board_impl(&mut self, record: &BoardRecord) -> Res<()> {
        self.precheck(false)?;
        self.pace()?;
        self.boot_check()?;
        self.make_room(4 + words_of(BOARD_BODY) + words_of(8 + 8 * self.r()?.n), false)?;
        let mut board = self.read_stored_board()?;
        if record.ceilings.iter().zip(board.ceilings.iter()).any(|(new, old)| new < old) {
            return Err(CommitError::Value);
        }
        // The stored tombstones stay; built in place, not as a second record on the stack.
        (board.schedule, board.ceilings) = (record.schedule, record.ceilings);
        let (seq, a_rec) = (self.next_seq()?, self.next_a_rec(false)?);
        let r = self.r()?;
        let man = self.new_manifest(&[(KIND_BOARD, 0, 0, seq)], &[], r.retired, r.spare);
        let parts = [Part::Board(&board), Part::Manifest(&man)];
        let (at, start) = self.write_set(&parts, seq, a_rec, Where::Log)?;
        self.bump_checked(a_rec)?;
        self.man = Some(self.man_from_buffer(at).ok_or(CommitError::Flash)?);
        self.materialize(&parts[0], seq, a_rec, start);
        self.board = self.decode_board_from_buffer().ok_or(CommitError::Flash)?;
        self.board_slot = Slot::Ok;
        Ok(())
    }

    /// `release`'s floors: those of the key's record if it reads, else the maximum over every complete key record and
    /// every kept floors with this hash; `None` when nothing has it, and the tombstone stays as it is.
    fn release_floors(&mut self, hash: &[u8; 32], slot: usize) -> Option<Floors> {
        if let Some(h) = self.r().ok()?.head(KIND_KEY, slot as u8) {
            if let Read::Complete(raw) = self.read_record(usize::from(h.addr)) {
                if raw.kind == KIND_KEY && raw.id == h.id && raw.seq == h.seq {
                    if let Some((record_hash, _, rec)) = get_key(&mut Reader::new(self.body(&raw))) {
                        if record_hash == *hash {
                            return Some(Floors { hash: record_hash, next_leaf: rec.next_leaf, marks: rec.marks });
                        }
                    }
                }
            }
        }
        let mut wanted = [None; K_MAX];
        wanted[0] = Some(*hash);
        self.gather_floors(&wanted)[0]
    }

    /// The kept floors of every slot in `wanted` (by its tombstone's hash): the maximum over every complete key record
    /// and every complete kind 7 record's kept floors with that hash, in all segments, cut tails included.
    fn gather_floors(&mut self, wanted: &[Option<[u8; 32]>; K_MAX]) -> [Option<Floors>; K_MAX] {
        let mut found: [Option<Floors>; K_MAX] = [None; K_MAX];
        let mut s = Scan::new();
        while let Some(raw) = self.scan_step(&mut s) {
            let body = self.body(&raw);
            let floors = match raw.kind {
                KIND_KEY => get_key(&mut Reader::new(body)).map(|(hash, _, rec)| Floors { hash, next_leaf: rec.next_leaf, marks: rec.marks }),
                // Kept floors count like a key record's; they have no `s_in`.
                KIND_DAMAGED => get_damaged(&mut Reader::new(body), raw.words).filter(|(key, _)| *key).and_then(|(_, f)| f),
                _ => None,
            };
            if let Some(f) = floors {
                for (slot, hash) in wanted.iter().enumerate() {
                    if *hash == Some(f.hash) {
                        raise_floors(&mut found[slot], &f);
                    }
                }
            }
        }
        found
    }

    /// The next segment after `old` in cyclic order that `Segments` calls erased and that is not the spare.
    fn next_erased(&self, old: usize) -> Res<usize> {
        let spare = self.man.map_or(NO_SEG, |m| m.spare);
        for k in 1..=SEGMENTS {
            let s = (old + k) % SEGMENTS;
            if self.seg_state(s) == SEG_ERASED && !(spare < SEGMENTS as u8 && s as u8 == spare) {
                return Ok(s);
            }
        }
        Err(CommitError::RetryLater)
    }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// Whether the head reads whole as the manifest names it: complete, with that kind, id and `seq`, and not a kind 7.
    pub(crate) fn head_whole(&mut self, h: &Head) -> Option<Raw> {
        match self.read_record(usize::from(h.addr)) {
            Read::Complete(raw) if raw.kind == h.kind && raw.id == h.id && raw.seq == h.seq => Some(raw),
            _ => None,
        }
    }

    /// Compaction. Every head word for word into the new segment, a damaged one as a kind 7 record with the head's own `seq`
    /// and its kept floors; a manifest with the next `seq` and the old segment among the retired, `Last`, the bump. The
    /// old segment is erased at once if this took one try, else it waits.
    fn compact(&mut self, set: usize, worn_ok: bool) -> Res<()> {
        let r = self.r()?;
        let old = r.seg();
        let (nseg, noff) = self.next_pos();
        let cut = nseg != old;
        // The kept floors of every taken slot, damaged or not, before a word of the new segment is written: this
        // compaction erases the old ones, and a record may turn unreadable only while it is copied.
        let hashes: [Option<[u8; 32]>; K_MAX] = core::array::from_fn(|slot| {
            self.board.tombstones.iter().flatten().find(|t| t.slot == Some(slot as u8)).map(|t| t.pubkey_hash)
        });
        let floors = self.gather_floors(&hashes);
        let none = || Part::Damaged { id: 0, kind: KIND_ITEM, seq: 0, floors: None };
        let mut parts: [Part<'_>; MAX_HEADS + 1] = [none(); MAX_HEADS + 1];
        let mut changes = [(0u8, 0u8, 0u16, 0u64); MAX_HEADS];
        let (mut n, mut at) = (0usize, 0usize);
        for h in r.heads[..r.n].iter() {
            let slot = usize::from(h.id);
            let read = self.read_record(usize::from(h.addr));
            let words = self.body_words(&read);
            let whole = matches!(&read, Read::Complete(x) if x.kind == h.kind && x.id == h.id && x.seq == h.seq);
            let marked = match h.kind {
                KIND_KEY => self.key_slot[slot] == Slot::Damaged,
                KIND_ITEM => self.item_slot[slot] == Slot::Damaged,
                _ => false,
            };
            // Kind 7 only for a key's record or item: a board or identity record that doesn't read whole while it is
            // copied is `Frozen(Damage)`, `Last` unchanged, nothing erased.
            let part = if h.kind >= KIND_BOARD {
                if !whole {
                    return Err(self.freeze(Freeze::Damage));
                }
                Part::Copy { from: usize::from(h.addr), words }
            } else {
                self.damaged_part(h, slot, &read, whole, marked, floors[slot].as_ref())
            };
            parts[n] = part;
            changes[n] = (h.kind, h.id, at as u16, h.seq);
            at += part.words();
            n += 1;
        }
        let heads = at;
        let manifest = 2 + words_of(8 + 8 * n);
        // A cut compaction starts over from `Next` in the same new segment only if `Segments` calls it used and there is
        // room for all heads with their manifest twice and after that for this commit's set twice; else that segment waits
        // for its erase and the next erased one is taken. Either way it takes more than one try.
        let room = noff + 2 * (heads + manifest) + 2 * set <= SEG_WORDS;
        let goes_on = cut && self.seg_state(nseg) == SEG_USED && room;
        let (seg, tries) = if goes_on { (nseg, 2) } else { (self.next_erased(old)?, if cut { 2 } else { 1 }) };
        let (seq, a_rec) = (self.next_seq()?, self.next_a_rec(worn_ok)?);
        let retired = (r.retired & !(1 << seg)) | (1 << old);
        let man = self.new_manifest(&changes[..n], &[], retired, r.spare);
        parts[n] = Part::Manifest(&man);
        let to = if goes_on { Where::Log } else { Where::First(seg) };
        let (at, start) = match self.write_set(&parts[..n + 1], seq, a_rec, to) {
            Ok(w) => w,
            // A read error between the check above and the copy: the board and identity heads again.
            Err(CommitError::Flash) => return Err(self.damage_or_flash()),
            Err(e) => return Err(e),
        };
        self.bump_checked(a_rec)?;
        let man = self.man_from_buffer(at).ok_or(CommitError::Flash)?;
        if let Some(h) = man.heads[..man.n].iter().find(|h| h.kind == KIND_IDENTITY) {
            self.identity_at = usize::from(h.addr);
        }
        self.man = Some(man);
        // A copy behind a failed first try is a second try too (§6.5): the old segment waits.
        if tries == 1 && start == 0 {
            self.erase_segment(old)?;
        }
        Ok(())
    }

    /// How a key's record or item goes over: word for word when it reads whole and was never found damaged; a head
    /// that is a kind 7 record already goes over word for word too, unless it has byte 0 and floors are found now;
    /// anything else as a kind 7 record under the head's `seq`, with the kept floors or none.
    fn damaged_part<'a>(&mut self, h: &Head, slot: usize, read: &Read, whole: bool, marked: bool, floors: Option<&'a Floors>) -> Part<'a> {
        let copy = Part::Copy { from: usize::from(h.addr), words: self.body_words(read) };
        if whole && !marked {
            return copy;
        }
        if let Read::Complete(x) = read {
            if x.kind == KIND_DAMAGED && x.id == h.id && x.seq == h.seq {
                if let Some((true, kept)) = get_damaged(&mut Reader::new(self.body(x)), x.words) {
                    if kept.is_some() || floors.is_none() {
                        return copy;
                    }
                }
            }
        }
        match h.kind {
            KIND_KEY => {
                self.mark_key(slot);
            }
            _ => {
                // The key can't sign without its item: its phase says so at once, not only after the next boot check.
                self.item_slot[slot] = Slot::Damaged;
                self.keys[slot].phase = Phase::FrozenDamage;
            }
        }
        Part::Damaged { id: h.id, kind: h.kind, seq: h.seq, floors }
    }

    fn body_words(&self, read: &Read) -> usize {
        match read {
            Read::Complete(raw) => raw.words,
            _ => 0,
        }
    }

    /// On a `Flash` from a compaction: `Frozen(Damage)` when the board or the identity head doesn't read now.
    fn damage_or_flash(&mut self) -> CommitError {
        for kind in [KIND_BOARD, KIND_IDENTITY] {
            if let Some(h) = self.r().ok().and_then(|r| r.head(kind, 0).copied()) {
                if self.head_whole(&h).is_none() {
                    return self.freeze(Freeze::Damage);
                }
            }
        }
        CommitError::Flash
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    thread_local! {
        /// Changes the merged record between the merge and `write_set`, so a commit can be made to fail its read-back.
        pub(super) static MANGLE: Cell<Option<fn(&mut KeyRecord)>> = const { Cell::new(None) };
    }

    /// Whatever goes wrong in the merged copy on its way to the flash, the read-back shows it.
    #[test]
    fn a_read_back_that_is_not_the_merge_is_refused() {
        let mut stored = KeyRecord::new(1 << 20);
        stored.next_leaf += 7;
        stored.marks.att_target_next = 50;
        let e = stored.next_leaf;
        let mut new = stored;
        new.next_leaf = e + 1;
        new.marks.att_target_next = 51;
        new.in_flight = Some(InFlight { e, m: [3; 40], r0: None, stage: Stage::Open });
        assert!(follows(&stored, &new, &merge(&stored, &new)));
        let wrong: [fn(&mut KeyRecord); 6] = [
            |r| r.in_flight.as_mut().unwrap().e -= 2,
            |r| r.next_leaf -= 3,
            |r| r.next_leaf += 3,
            |r| r.marks.att_target_next -= 1,
            |r| r.phase = Phase::Cold,
            |r| r.fee_at += 1,
        ];
        for (i, change) in wrong.iter().enumerate() {
            let mut back = merge(&stored, &new);
            change(&mut back);
            assert!(!follows(&stored, &new, &back), "change {i} in the merged copy");
        }
        // The caller's record went wrong after the first check, so the merge agrees with it: the rules still refuse it.
        let wrong: [fn(&mut KeyRecord); 6] = [
            |r| r.in_flight.as_mut().unwrap().e -= 2,
            |r| r.next_leaf -= 3,
            |r| r.phase = Phase::Cold,
            |r| r.phase = Phase::Retired,
            |r| r.anomalies = r.anomaly_base + F,
            |r| r.fee = Some([1; 20]),
        ];
        for (i, change) in wrong.iter().enumerate() {
            let mut bad = new;
            change(&mut bad);
            assert!(!follows(&stored, &bad, &merge(&stored, &bad)), "change {i} in the caller's record");
        }
    }

    /// Flash, registers and counter of one board, shared by the three handles.
    struct Board {
        flash: hal_mem::MemFlash,
        regs: [u32; 4],
        counter: u32,
    }

    #[derive(Clone)]
    struct Handle(Rc<RefCell<Board>>);

    impl Flash for Handle {
        fn geometry(&self) -> hal::Geometry {
            self.0.borrow().flash.geometry()
        }
        fn read_word(&self, addr: usize) -> Result<[u8; 16], hal::FlashError> {
            self.0.borrow().flash.read_word(addr)
        }
        fn program_word(&mut self, addr: usize, word: [u8; 16]) -> Result<(), hal::FlashError> {
            self.0.borrow_mut().flash.program_word(addr, word)
        }
        fn erase_page(&mut self, page: usize) -> Result<(), hal::FlashError> {
            self.0.borrow_mut().flash.erase_page(page)
        }
    }

    impl Anchor for Handle {
        fn read(&self) -> u32 {
            self.0.borrow().counter
        }
        fn bump(&mut self) -> u32 {
            let mut b = self.0.borrow_mut();
            b.counter = b.counter.saturating_add(1);
            b.counter
        }
    }

    impl Retained for Handle {
        fn get(&self, register: Register) -> u32 {
            self.0.borrow().regs[register as usize]
        }
        fn set(&mut self, register: Register, value: u32) {
            self.0.borrow_mut().regs[register as usize] = value;
        }
    }

    /// A merged copy that goes wrong after the merge is `Flash`; `Last` and the counter stay; the next commit succeeds.
    #[test]
    fn a_merged_copy_that_goes_wrong_before_the_write_is_flash() {
        let board = Rc::new(RefCell::new(Board { flash: hal_mem::MemFlash::with_geometry(8192, 64), regs: [0; 4], counter: 0 }));
        let h = Handle(board.clone());
        let mut s = SoloStore::open(h.clone(), h.clone(), h, 2);
        let identity = Identity { board_id: [1; 32], admin_hash: [2; 32], rdp_level: 0, generation: 0, a_hw: 0 };
        let board_rec = BoardRecord { tombstones: [None; K_TOMB], schedule: Schedule { entries: [None; MAX_FORKS] }, ceilings: [0; K_MAX] };
        s.provision(&identity, &[1, 2, 3], &board_rec).unwrap();
        let item = KeyItem {
            pubkey: PublicKey { p: [1; 20], root: [2; 20] },
            b: 23,
            range: LeafRange { lo: 1 << 20, hi: 1 << 23 },
            vrf_root: [3; 40],
            network: Network { genesis_validators_root: [4; 32], chain_id: 1, genesis_time: 0 },
            sealed_seed: [5; 64],
            sealed_prf: [6; 64],
            sealed_vrf: [7; 64],
        };
        s.commit_new_key(0, &item, &KeyRecord::new(1 << 20), 0).unwrap();
        let last = board.borrow().regs[Register::Last as usize];
        let counter = board.borrow().counter;
        MANGLE.with(|m| m.set(Some(|r| r.next_leaf += 1)));
        let mut next = KeyRecord::new(1 << 20);
        next.next_leaf += 1;
        assert_eq!(s.commit_key(0, &next), Err(CommitError::Flash));
        MANGLE.with(|m| m.set(None));
        assert_eq!((board.borrow().regs[Register::Last as usize], board.borrow().counter), (last, counter));
        assert_eq!(s.key(0).map(|k| k.next_leaf), Some(1 << 20));
        assert_eq!(s.commit_key(0, &next).map(|k| k.next_leaf), Ok((1 << 20) + 1));
    }
}
