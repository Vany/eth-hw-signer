//! The boot procedure (§6.6), in its order. Boot writes no record and bumps only in steps 2 and 4.
use crate::codec::*;
use crate::format::*;
use crate::*;

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    pub(crate) fn boot(&mut self) {
        let last = self.regs.get(Register::Last);
        if last != 0 {
            // Step 0: the manifest at `Last` must be complete, else `Frozen(Damage)`, or `Factory` with no identity readable.
            if let Some(r) = self.read_manifest(last as usize - 1) {
                self.boot_from_r(r, None);
            } else {
                let info = self.scan_all();
                self.no_manifest(&info);
            }
            return;
        }
        // `Last` = 0: all four segments for complete manifests; the newest has the highest `seq`, on equal `seq` the later.
        let info = self.scan_all();
        if !info.written {
            self.blank_board();
            return;
        }
        let r = match info.newest {
            Some((at, _, true)) => self.read_manifest(at),
            Some(..) => {
                self.take_identity(&info);
                self.damage_or_factory();
                return;
            }
            None => None,
        };
        if let Some(r) = r {
            self.boot_from_r(r, Some(info));
            return;
        }
        // Step 1: written words but no complete manifest: `Factory`, or as `Last` = 0 below.
        self.take_identity(&info);
        if self.live() <= O || self.identity.is_none() {
            self.factory();
        } else {
            self.freeze(Freeze::CounterLost);
        }
    }

    /// Step 0 when the manifest at `Last` doesn't read, at boot and in a commit's boot check.
    pub(crate) fn no_manifest(&mut self, info: &ScanInfo) {
        self.take_identity(info);
        if info.written {
            self.damage_or_factory();
        } else {
            self.blank_board();
        }
    }

    /// Step 1 with no written word: `live <= O` awaits provisioning; else nothing is there, though the counter has run.
    fn blank_board(&mut self) {
        self.state = if self.live() <= O {
            BoardState::AwaitProvisioning
        } else {
            BoardState::Frozen(Freeze::StoreMissing)
        };
    }

    fn damage_or_factory(&mut self) {
        if self.identity.is_some() {
            self.freeze(Freeze::Damage);
        } else {
            self.factory();
        }
    }

    pub(crate) fn factory(&mut self) -> CommitError {
        if !matches!(self.state, BoardState::Frozen(_)) {
            self.state = BoardState::Factory;
        }
        CommitError::State(self.state)
    }

    /// Of all complete identity records the one with the highest `seq`, never the first one found: an older one may name
    /// an older admin.
    pub(crate) fn take_identity(&mut self, info: &ScanInfo) {
        self.identity = None;
        if let Some((_, at)) = info.identity {
            if let Read::Complete(r) = self.read_record(at) {
                let id = (r.kind == KIND_IDENTITY).then(|| get_identity(&mut Reader::new(self.body(&r)))).flatten();
                if let Some((id, _)) = id {
                    self.identity = Some(id);
                    self.identity_at = at;
                }
            }
        }
    }

    pub(crate) fn read_wiped(&mut self, at: u16, seq: u64) -> Option<Wiped> {
        match self.read_record(usize::from(at)) {
            Read::Complete(r) if r.kind == KIND_WIPED && r.seq == seq => get_wiped(&mut Reader::new(self.body(&r))),
            _ => None,
        }
    }

    /// Boot step 2 and the wipe's step 4: every other segment not called erased, at once; one already `erasing` waits like a repeat.
    pub(crate) fn erase_all_but(&mut self, keep: usize) {
        for seg in 0..SEGMENTS {
            if seg != keep && !matches!(self.seg_state(seg), SEG_ERASED | SEG_ERASING) {
                let _ = self.erase_segment(seg);
            }
        }
    }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// Boot steps 2 to 6 with R read whole. `info`: the scan, when `Last` was 0.
    fn boot_from_r(&mut self, r: Man, info: Option<ScanInfo>) {
        let last = self.regs.get(Register::Last);
        self.man = Some(r);
        // Step 2: R's own wiped record, while the counter hasn't passed it; only R's own matters here.
        if r.wiped != NO_ADDR && self.live() <= r.a_rec && info.as_ref().is_none_or(|i| i.identity.is_none()) {
            match self.read_wiped(r.wiped, r.seq) {
                Some(w) => {
                    self.next_admin = Some(w.next_admin);
                    let info = self.scan_all();
                    self.take_identity(&info);
                    if self.bump_until(r.a_rec).is_err() {
                        return;
                    }
                    // The state first: a register fault in an erase must not be covered by it.
                    self.state = BoardState::AwaitProvisioning;
                    self.erase_all_but(r.seg());
                    return;
                }
                None => {
                    // Its next admin and tombstones are gone: no bump and no erase.
                    let info = self.scan_all();
                    self.take_identity(&info);
                    self.damage_or_factory();
                    return;
                }
            }
        }
        // The identity is the one the newest manifest names, or, with `Last` = 0, the scan's.
        if let Some(info) = &info {
            self.take_identity(info);
        }
        let live = self.live();
        // Steps 3 and 4 only behind a manifest that `Last` names: with `Last` = 0 the board is already frozen.
        if last == 0 {
            // `Last` = 0 and none of the above: a manifest found with it is never accepted.
            if self.identity.is_none() {
                self.factory();
            } else {
                self.freeze(Freeze::CounterLost);
            }
        } else if live < O {
            self.freeze(Freeze::CounterLost);
        } else if r.a_rec as u64 == live as u64 + 1 {
            // A bump that fails here freezes, but the heads are still decoded below.
            let _ = self.bump_checked(r.a_rec);
        } else if r.a_rec < live {
            self.freeze(Freeze::OldStore);
        } else if r.a_rec as u64 > live as u64 + 1 {
            self.freeze(Freeze::CounterLost);
        }
        // Step 5: on a frozen board the heads are decoded all the same, so that `key`, `item` and `board` answer.
        for h in r.heads[..r.n].iter() {
            let _ = self.check_head(h);
        }
        for slot in 0..K_MAX {
            if self.key_slot[slot] == Slot::Ok && self.item_slot[slot] == Slot::Damaged {
                self.keys[slot].phase = Phase::FrozenDamage;
            }
        }
        if last == 0 || self.identity.is_none() {
            match &info {
                Some(info) => self.take_identity(info),
                None => {
                    let info = self.scan_all();
                    self.take_identity(&info);
                }
            }
        }
        if self.identity.as_ref().is_some_and(|i| i.rdp_level != self.rdp_level) {
            self.freeze(Freeze::Level);
        }
        // After the state is accepted and before anything else is written: a cut write raises `Cuts`.
        self.note_cut();
    }

    /// A cut write: `Next` lies beyond the end of the newest verified manifest `Last` names, in the same segment, or
    /// `Next` is in another segment (a cut compaction). Counted only when that `Next` differs from the position stored
    /// in the upper 16 bits of `Cuts`, so one cut is counted once. Two failed tries with power on also leave `Next`
    /// beyond the manifest and so count once at the next boot (2 s). Only on a `Ready` board.
    fn note_cut(&mut self) {
        if self.state != BoardState::Ready {
            return;
        }
        let Some(man) = self.man else { return };
        if self.regs.get(Register::Last) == 0 {
            return;
        }
        let (seg, off) = self.next_pos();
        let end = man.addr + 2 + words_of(8 + 8 * man.n);
        let next_at = seg * SEG_WORDS + off;
        let mark = self.next_mark();
        let raw = self.regs.get(Register::Cuts);
        if (seg != man.seg() || next_at > end) && (raw >> 16) != mark {
            let count = ((raw & 0xFFFF) as u16).saturating_add(1) as u32;
            let _ = self.set_reg(Register::Cuts, (mark << 16) | count);
        }
    }

    /// Boot step 5, one head at the address the manifest names, and nowhere else.
    pub(crate) fn check_head(&mut self, h: &Head) -> Res<()> {
        match self.read_record(usize::from(h.addr)) {
            Read::Complete(r) if r.kind == h.kind && r.id == h.id && r.seq == h.seq => self.take_head(h, &r),
            // A kind 7 record with the entry's id and `seq` and its kind in the body means damaged.
            Read::Complete(r) if r.kind == KIND_DAMAGED && r.id == h.id && r.seq == h.seq && self.body(&r).first() == Some(&h.kind) => {
                self.head_damaged(h)
            }
            // Complete but another, or the header word reads blank.
            Read::Blank | Read::Complete(_) => Err(self.freeze(Freeze::Heads)),
            Read::Broken => self.head_damaged(h),
        }
    }

    fn take_head(&mut self, h: &Head, raw: &Raw) -> Res<()> {
        let slot = usize::from(h.id);
        match h.kind {
            KIND_KEY => match get_key(&mut Reader::new(self.body(raw))) {
                Some((_, _, rec)) => {
                    self.keys[slot] = rec;
                    self.key_slot[slot] = Slot::Ok;
                    Ok(())
                }
                None => self.head_damaged(h),
            },
            KIND_ITEM => match get_item(&mut Reader::new(self.body(raw))) {
                Some(item) => {
                    self.items[slot] = item;
                    self.item_slot[slot] = Slot::Ok;
                    Ok(())
                }
                None => self.head_damaged(h),
            },
            KIND_BOARD => match get_board(&mut Reader::new(self.body(raw))) {
                Some(board) => {
                    self.board = board;
                    self.board_slot = Slot::Ok;
                    Ok(())
                }
                None => self.head_damaged(h),
            },
            _ => match get_identity(&mut Reader::new(self.body(raw))) {
                Some((identity, _)) => {
                    self.identity = Some(identity);
                    self.identity_at = usize::from(h.addr);
                    Ok(())
                }
                None => self.head_damaged(h),
            },
        }
    }

    /// Not complete, or damaged: a key's record or item marks that key damaged; the board record, the identity record
    /// and the newest manifest can't be read.
    fn head_damaged(&mut self, h: &Head) -> Res<()> {
        let slot = usize::from(h.id);
        match h.kind {
            KIND_KEY => {
                self.mark_key(slot);
                Ok(())
            }
            KIND_ITEM => {
                self.item_slot[slot] = Slot::Damaged;
                Ok(())
            }
            KIND_BOARD => {
                self.board_slot = Slot::Damaged;
                Err(self.freeze(Freeze::Damage))
            }
            _ => {
                let info = self.scan_all();
                self.take_identity(&info);
                Err(if self.identity.is_some() { self.freeze(Freeze::Damage) } else { self.factory() })
            }
        }
    }
}
