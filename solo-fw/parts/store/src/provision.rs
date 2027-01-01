//! Provisioning, the first write of a fresh or wiped board (§6.6).
use crate::codec::*;
use crate::format::*;
use crate::write::*;
use crate::*;

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    fn segment_blank(&self, seg: usize) -> bool {
        (seg * SEG_WORDS..(seg + 1) * SEG_WORDS).all(|w| self.flash.read_word(w) == Ok(BLANK))
    }

    pub(crate) fn provision_impl(&mut self, identity: &Identity, blob: &[u8], board: &BoardRecord) -> Res<()> {
        if self.state != BoardState::AwaitProvisioning {
            return Err(CommitError::State(self.state));
        }
        let fresh = self.next_admin.is_none();
        let wiped_at = if fresh { NO_ADDR } else { self.r()?.wiped };
        let keep = (wiped_at != NO_ADDR).then(|| usize::from(wiped_at) / SEG_WORDS);
        // `RetryLater` while, after a wipe, any segment but the wiped record's isn't erased.
        if keep.is_some_and(|k| (0..SEGMENTS).any(|s| s != k && self.seg_state(s) != SEG_ERASED)) {
            return Err(CommitError::RetryLater);
        }
        if blob.len() > IDENTITY_BLOB_MAX {
            return Err(CommitError::Value);
        }
        self.bump_until(O)?;
        let live = self.live();
        let (generation, a_hw, tombstones) = match (fresh, wiped_at) {
            // `G` = max(`G` of the wiped record + 1, `live`), `A_hw` from it; its tombstones with `s_in` = 1: held in an
            // earlier era.
            (false, at) => {
                let mut w = self.read_wiped(at, self.r()?.seq).ok_or_else(|| self.freeze(Freeze::Damage))?;
                for t in w.tombstones.iter_mut().flatten() {
                    t.s_in = 1;
                    t.slot = None;
                }
                (w.generation.saturating_add(1).max(live), w.a_hw, w.tombstones)
            }
            // The same on a fresh board with 0 and 0 before it, and no tombstones: a caller's value is ignored.
            (true, _) => (live.max(1), 0, [None; K_TOMB]),
        };
        // On a fresh board segments that read blank are erased without an erase; one called used (a cut first
        // provisioning, whose first word may only seem blank) is left aside for `idle`.
        if fresh {
            for s in 0..SEGMENTS {
                if self.seg_state(s) == SEG_UNKNOWN && self.segment_blank(s) {
                    self.set_seg(s, SEG_ERASED)?;
                }
            }
        }
        let mut erased = [0usize; SEGMENTS];
        let mut n = 0;
        for s in 0..SEGMENTS {
            if Some(s) != keep && self.seg_state(s) == SEG_ERASED {
                erased[n] = s;
                n += 1;
            }
        }
        // The wiped record's segment apart, fewer than two erased ones: no room for the set and a spare.
        if n < 2 {
            return Err(CommitError::RetryLater);
        }
        let (seg, spare) = (erased[0], erased[1] as u8);
        let (seq, retired) = if fresh {
            (1, 0)
        } else {
            // `seq` = the wiped manifest's + 1; the wiped record's segment is listed as retired.
            let m = self.r()?;
            let carried = m.retired & !(1 << seg);
            (m.seq + 1, keep.map_or(carried, |k| carried | (1 << k)))
        };
        let a_rec = self.next_a_rec(false)?;
        if seq >= SEQ_MAX {
            return Err(CommitError::CounterWorn);
        }
        let identity = Identity { board_id: identity.board_id, admin_hash: identity.admin_hash, rdp_level: self.rdp_level, generation, a_hw };
        // Its ceilings all 0, whatever the caller passes: there is no key yet.
        let board = BoardRecord { tombstones, schedule: board.schedule, ceilings: [0; K_MAX] };
        let board_at = 2 + words_of(IDENTITY_FIXED + blob.len());
        let mut heads = [SetHead { kind: 0, id: 0, seq: 0, at: At::Keep(0) }; MAX_HEADS];
        heads[0] = SetHead { kind: KIND_BOARD, id: 0, seq, at: At::InSet(board_at as u16) };
        heads[1] = SetHead { kind: KIND_IDENTITY, id: 0, seq, at: At::InSet(0) };
        let man = SetMan { retired, spare, wiped: None, n: 2, heads };
        let parts = [Part::Identity { identity: &identity, blob }, Part::Board(&board), Part::Manifest(&man)];
        let (at, _) = self.write_set(&parts, seq, a_rec, Where::First(seg))?;
        self.bump_checked(a_rec)?;
        let man = self.man_from_buffer(at).ok_or(CommitError::Flash)?;
        self.identity_at = man.head(KIND_IDENTITY, 0).map_or(WORDS, |h| usize::from(h.addr));
        self.man = Some(man);
        self.identity = Some(identity);
        self.board = board;
        self.board_slot = Slot::Ok;
        self.next_admin = None;
        self.state = BoardState::Ready;
        Ok(())
    }
}
