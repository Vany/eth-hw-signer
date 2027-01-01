//! Second part: `commit_start` with tombstones the test encodes itself; `release`; the ceilings; and a cut at
//! every step of these, which leaves all old entries with the old heads or all new ones with the new heads.
// Each test file uses a part of the shared world.
#[allow(dead_code)]
mod common;
use common::fmt;
use common::*;

fn lo() -> u32 {
    1 << 20
}

fn hi() -> u64 {
    1 << 23
}

fn tomb(s: &Solo, k: u8) -> Tombstone {
    *s.board().unwrap().tombstones.iter().flatten().find(|t| t.pubkey_hash == pubkey_hash(&item(k + 1).pubkey)).unwrap()
}

/// The record at the head the newest manifest names for this kind and slot: its address and `seq`.
fn head(w: &Rc<RefCell<World>>, kind: u8, id: u8) -> (usize, u64) {
    let w = w.borrow();
    let (heads, _, _, _) = fmt::read_manifest(&w, w.regs[1] as usize - 1).unwrap();
    let (_, _, at, seq) = heads.iter().find(|(k, i, _, _)| *k == kind && *i == id).unwrap();
    (usize::from(*at), *seq)
}

fn a_rec_at(w: &Rc<RefCell<World>>, at: usize) -> u32 {
    let w = w.borrow();
    u32::from_be_bytes(w.word(at + fmt::header(&w, at).unwrap().2 + 1)[8..12].try_into().unwrap())
}

/// Rewrites the board record with one tombstone's `next_leaf` changed, and the manifest over it, where no log
/// names either, and points `Last` at that manifest.
fn craft_tombstone_next_leaf(w: &Rc<RefCell<World>>, k: u8, next_leaf: u32) {
    let (board_at, board_seq) = head(w, fmt::BOARD, 0);
    let board_a_rec = a_rec_at(w, board_at);
    let man_at = w.borrow().regs[1] as usize - 1;
    let man_seq = u64::from_be_bytes(w.borrow().word(man_at)[8..16].try_into().unwrap());
    let man_a_rec = a_rec_at(w, man_at);
    let (heads, retired, spare, wiped) = fmt::read_manifest(&w.borrow(), man_at).unwrap();
    let s = restart(w, 2);
    let mut board = *s.board().unwrap();
    drop(s.into_parts());
    let hash = pubkey_hash(&item(k + 1).pubkey);
    board.tombstones.iter_mut().flatten().find(|t| t.pubkey_hash == hash).unwrap().next_leaf = next_leaf;
    let at = { let w = w.borrow(); w.regs[0] as usize & 0xFFFF };
    let board_words = 2 + (fmt::board_body(&board).len() + 15) / 16;
    fmt::put(&mut w.borrow_mut(), at, &fmt::frame(fmt::BOARD, 0, &fmt::board_body(&board), board_seq, board_a_rec));
    let heads: Vec<(u8, u8, u16, u64)> = heads.iter().map(|(k, i, a, s)| (*k, *i, if *k == fmt::BOARD { at as u16 } else { *a }, *s)).collect();
    fmt::put(&mut w.borrow_mut(), at + board_words, &fmt::frame(fmt::MANIFEST, 0, &fmt::manifest_body(&heads, retired, spare, wiped), man_seq, man_a_rec));
    w.borrow_mut().regs[1] = (at + board_words) as u32 + 1;
}

fn provisioned_cold() -> (Rc<RefCell<World>>, Solo) {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    s.commit_new_key(1, &item(2), &cold(0), 5).unwrap();
    let mut raised = cold(lo());
    raised.next_leaf = lo() + 7;
    raised.marks.att_target_next = 20;
    s.commit_key(1, &raised).unwrap();
    (w, s)
}

/// `s_in` of the key in `slot` as the flash has it at the newest heads: in its key record, and in the tombstone of the
/// board record that names the slot.
fn s_in_bytes(w: &Rc<RefCell<World>>, slot: u8) -> (u64, u64) {
    let (key_at, board_at) = (head(w, fmt::KEY, slot).0, head(w, fmt::BOARD, 0).0);
    let w = w.borrow();
    let body = |at: usize| -> Vec<u8> { (1..fmt::header(&w, at).unwrap().2 + 1).flat_map(|i| w.word(at + i)).collect() };
    let (key, board) = (body(key_at), body(board_at));
    let t = (0..K_TOMB).map(|i| &board[i * 87..][..87]).find(|t| t[0] == 1 && t[1..33] == key[..32]).unwrap();
    assert_eq!((t[41], t[42]), (1, slot));
    (u64::from_be_bytes(key[32..40].try_into().unwrap()), u64::from_be_bytes(t[33..41].try_into().unwrap()))
}

/// `commit_start`: the stored record has raised floors and the caller passes lower ones; the tombstone's own floor
/// in the range counts, at `hi` every leaf is used.
#[test]
fn commit_start_with_a_crafted_tombstone() {
    for (own, expected) in [(lo() + 1, Some(lo() + 1)), (hi() as u32 - 1, Some(hi() as u32 - 1)), (hi() as u32, None)] {
        let (w, s) = provisioned_cold();
        drop(s.into_parts());
        craft_tombstone_next_leaf(&w, 1, own);
        let mut s = restart(&w, 2);
        assert_eq!((s.state(), tomb(&s, 1).next_leaf), (BoardState::Ready, own));
        let mut start = KeyRecord::new(12345);
        start.marks.block_slot_next = 9;
        let r = s.commit_start(1, &start, 3);
        let Some(expected) = expected else {
            assert_eq!(r, Err(CommitError::Value), "at hi every leaf is used");
            assert_eq!(s.key(1).map(|k| k.phase), Some(Phase::Cold));
            continue;
        };
        // The marks are the maximum of the new record, the stored one and the tombstone's; `next_leaf` is the
        // tombstone's own floor in the range, whatever the caller passed.
        let started = r.unwrap();
        assert_eq!((started.phase, started.next_leaf, started.marks.block_slot_next, started.marks.att_target_next), (Phase::Active, expected, 9, 20));
        // One new `s_in`, higher than any before; the slot it had; the ceiling it was given.
        let t = tomb(&s, 1);
        assert_eq!((t.slot, t.next_leaf, t.marks.block_slot_next, t.s_in), (Some(1), expected, 9, 4));
        assert_eq!(s.board().unwrap().ceilings[1], 3);
        // `s_in` is read from the bytes of both records and equals the `seq` in their own headers.
        assert_eq!((head(&w, fmt::KEY, 1).1, head(&w, fmt::BOARD, 0).1), (4, 4));
        assert_eq!(s_in_bytes(&w, 1), (4, 4));
        drop(s.into_parts());
        let s = restart(&w, 2);
        assert_eq!(s.key(1), Some(&started));
        assert_eq!(tomb(&s, 1), t);
    }
}

/// A `commit_start` that itself compacts: one new `s_in` in both records, equal to the `seq` in their headers. An item
/// that stops reading at any point of it: the key doesn't start. `Value` when the boot check or the compaction's look
/// found it; `Flash`, with the old segment as it was, when it went during the copy: the next commit's boot check finds it.
#[test]
fn commit_start_that_compacts() {
    let (w, mut s) = provisioned_cold();
    let same = BoardRecord { tombstones: [None; K_TOMB], ..*s.board().unwrap() };
    while (w.borrow().regs[0] as usize & 0xFFFF) + 770 <= 8192 {
        s.commit_board(&same).unwrap();
    }
    drop(s.into_parts());
    let good = w.borrow().snap();
    let seg = |w: &Rc<RefCell<World>>| w.borrow().regs[1] / 8192;
    let (old_seg, item_at) = (seg(&w), head(&w, fmt::ITEM, 1).0);
    let mut found_by_the_compaction = 0;
    for skip in 0.. {
        assert!(skip < 100, "a start without a fault never came");
        w.borrow_mut().restore(&good);
        let mut s = open(&w, 2);
        w.borrow_mut().fail_reads_after(item_at, skip);
        let r = s.commit_start(1, &KeyRecord::new(0), 3);
        if let Ok(started) = r {
            assert_ne!(seg(&w), old_seg, "the start compacted");
            assert_eq!((started.phase, s.item(1)), (Phase::Active, Some(&item(2))));
            let seq = head(&w, fmt::KEY, 1).1;
            assert_eq!((head(&w, fmt::BOARD, 0).1, s_in_bytes(&w, 1), tomb(&s, 1).s_in), (seq, (seq, seq), seq));
            break;
        }
        assert_eq!(tomb(&s, 1).s_in, 2, "skip {skip}");
        if r == Err(CommitError::Flash) {
            assert_eq!((seg(&w), s.key(1).map(|k| k.phase)), (old_seg, Some(Phase::Cold)), "skip {skip}");
            assert_eq!(s.commit_start(1, &KeyRecord::new(0), 3), Err(CommitError::Value), "skip {skip}");
        } else {
            assert_eq!(r, Err(CommitError::Value), "skip {skip}");
        }
        assert_eq!((s.key(1).map(|k| k.phase), s.item(1), tomb(&s, 1).s_in), (Some(Phase::FrozenDamage), None, 2), "skip {skip}");
        found_by_the_compaction += usize::from(seg(&w) != old_seg);
        drop(s.into_parts());
        let phase = restart(&w, 2).key(1).map(|k| k.phase);
        assert_eq!(phase, Some(if seg(&w) != old_seg { Phase::FrozenDamage } else { Phase::Cold }), "skip {skip}");
    }
    assert!(found_by_the_compaction > 0);
}

/// `next_leaf` is the `lo` of the item's range, also when the caller passes another one or the tombstone's is 0,
/// below `lo` or above `hi`.
#[test]
fn commit_start_takes_lo() {
    for own in [0, lo() - 1, 1 << 24] {
        let (w, s) = provisioned_cold();
        drop(s.into_parts());
        if own != 0 {
            craft_tombstone_next_leaf(&w, 1, own);
        }
        let mut s = restart(&w, 2);
        assert_eq!(tomb(&s, 1).next_leaf, own);
        let start = KeyRecord::new(lo() + 500);
        let started = s.commit_start(1, &start, 0).unwrap();
        // The tombstone's `next_leaf` never falls.
        assert_eq!((started.next_leaf, tomb(&s, 1).next_leaf, s.board().unwrap().ceilings[1]), (lo(), own.max(lo()), 0));
        s.into_parts();
    }
}

/// What a board shows, to compare whole: the ceilings, each key's `next_leaf`, each tombstone's `s_in` by slot.
fn observe(s: &Solo) -> (Vec<u64>, Vec<Option<u32>>, Vec<Option<u64>>) {
    let b = s.board().unwrap();
    let keys = (0..K_MAX as u8).map(|k| s.key(k).filter(|k| k.phase != Phase::FrozenDamage).map(|r| r.next_leaf)).collect();
    let tombs = (0..K_MAX as u8).map(|k| b.tombstones.iter().flatten().find(|t| t.slot == Some(k)).map(|t| t.s_in)).collect();
    (b.ceilings.to_vec(), keys, tombs)
}

/// A cut at every step of `act`, in every mode of t1_cuts.rs: after the restart the board shows all old or all new.
fn cut_table(w: &Rc<RefCell<World>>, setup: impl FnOnce(&mut Solo), act: impl Fn(&mut Solo) -> Result<(), CommitError>) {
    *w.borrow_mut() = World::new();
    let mut s = restart(w, 2);
    setup(&mut s);
    drop(s.into_parts());
    let good = w.borrow().snap();
    let mut s = restart(w, 2);
    let old = observe(&s);
    act(&mut s).unwrap();
    let new = observe(&s);
    assert_ne!(old, new);
    let kinds = w.borrow().since(&good);
    drop(s.into_parts());
    for (n, kind) in kinds.iter().enumerate() {
        for mode in Mode::of(*kind) {
            w.borrow_mut().restore(&good);
            let mut s = open(w, 2);
            w.borrow_mut().cut_at(n as u64, *mode);
            let _ = act(&mut s);
            drop(s.into_parts());
            let s = restart(w, 2);
            let now = observe(&s);
            assert!(now == old || now == new, "step {n} {mode:?}: neither old nor new\n{now:?}");
            assert!(matches!(s.state(), BoardState::Ready), "step {n} {mode:?}: {:?}", s.state());
        }
    }
}

#[test]
fn a_cut_at_each_step_of_the_ceiling_writes() {
    let w = world();
    cut_table(&w, |s| {
        s.provision(&identity(1), &blob(100), &board()).unwrap();
        s.commit_new_key(0, &item(1), &record(lo(), 0), 10).unwrap();
        s.commit_new_key(1, &item(2), &cold(0), 20).unwrap();
        for k in 2..6u8 {
            s.commit_new_key(k, &item(k + 1), &record(lo(), 0), u64::from(k) * 100).unwrap();
        }
    }, |s| s.commit_new_key(6, &item(7), &record(lo(), 0), 77));
    cut_table(&w, |s| {
        s.provision(&identity(1), &blob(100), &board()).unwrap();
        s.commit_new_key(1, &item(2), &cold(0), 20).unwrap();
        for k in 2..6u8 {
            s.commit_new_key(k, &item(k + 1), &record(lo(), 0), u64::from(k) * 100).unwrap();
        }
    }, |s| s.commit_start(1, &KeyRecord::new(0), 33).map(|_| ()));
    cut_table(&w, |s| {
        s.provision(&identity(1), &blob(100), &board()).unwrap();
        s.commit_new_key(1, &item(2), &cold(0), 20).unwrap();
        for k in 2..6u8 {
            s.commit_new_key(k, &item(k + 1), &record(lo(), 0), u64::from(k) * 100).unwrap();
        }
    }, |s| s.release(&pubkey_hash(&item(2).pubkey)));
    cut_table(&w, |s| {
        s.provision(&identity(1), &blob(100), &board()).unwrap();
        for k in 0..6u8 {
            s.commit_new_key(k, &item(k + 1), &record(lo(), 0), u64::from(k) * 100).unwrap();
        }
    }, |s| {
        let mut b = board();
        b.ceilings = core::array::from_fn(|k| 500 + k as u64 * 10);
        s.commit_board(&b)
    });
}

#[test]
fn ceilings() {
    let w = world();
    let mut s = restart(&w, 2);
    let mut given = board();
    given.ceilings[3] = 9;
    given.ceilings[4] = 1;
    s.provision(&identity(1), &blob(100), &given).unwrap();
    assert_eq!(s.board().unwrap().ceilings, [0; K_MAX], "a provision that passes ceilings: all 0");
    s.commit_new_key(0, &item(1), &record(lo(), 0), 10).unwrap();
    s.commit_new_key(1, &item(2), &cold(0), 0).unwrap();
    let mut higher = board();
    higher.ceilings = s.board().unwrap().ceilings;
    higher.ceilings[5] = 5;
    assert_eq!(s.commit_board(&higher), Ok(()));
    // `commit_board` with one entry lower by 1, for a taken and for an empty slot: `Value`, nothing written.
    for slot in [0usize, 5] {
        let mut lower = board();
        lower.ceilings = s.board().unwrap().ceilings;
        lower.ceilings[slot] -= 1;
        let before = w.borrow().steps;
        assert_eq!(s.commit_board(&lower), Err(CommitError::Value));
        assert_eq!(w.borrow().steps, before);
    }
    assert_eq!(&s.board().unwrap().ceilings[..6], &[10, 0, 0, 0, 0, 5]);
    // `commit_start` leaves exactly the value it was given, 0 too, and one below what stood there.
    assert_eq!(s.commit_start(1, &KeyRecord::new(0), 0).map(|_| ()), Ok(()));
    assert_eq!(s.board().unwrap().ceilings[1], 0);
    s.release(&pubkey_hash(&item(1).pubkey)).unwrap();
    assert_eq!(s.board().unwrap().ceilings[0], 0);
    // `commit_new_key` into the released slot: the given value, whatever stood there; every other entry stays.
    s.commit_new_key(0, &item(9), &record(lo(), 0), 0).unwrap();
    let b = *s.board().unwrap();
    assert_eq!(&b.ceilings[..6], &[0, 0, 0, 0, 0, 5]);
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.board().unwrap().ceilings, b.ceilings);
    while w.borrow().regs[1] / 8192 == 0 {
        s.commit_board(&b).unwrap();
    }
    drop(s.into_parts());
    assert_eq!(restart(&w, 2).board().unwrap().ceilings, b.ceilings);
}

#[test]
fn release_rules() {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    for k in 0..6u8 {
        s.commit_new_key(k, &item(k + 1), &if k == 1 { cold(0) } else { record(lo(), 0) }, u64::from(k)).unwrap();
        for step in 1..=4u32 {
            let mut next = record(lo(), step);
            if k == 1 {
                next.phase = Phase::Cold;
            }
            s.commit_key(k, &next).unwrap();
        }
    }
    let mut frozen = record(lo(), 5);
    frozen.phase = Phase::FrozenAnomaly;
    assert_eq!(s.commit_key(2, &frozen), Ok(frozen));
    // A cold, an active and an anomaly-frozen key leave an empty slot and the floors of their last record.
    for (k, next) in [(1u8, lo() + 4), (0, lo() + 4), (2, lo() + 5)] {
        assert_eq!(s.release(&pubkey_hash(&item(k + 1).pubkey)), Ok(()));
        assert_eq!((s.key(k), s.item(k), s.board().unwrap().ceilings[usize::from(k)]), (None, None, 0));
        assert_eq!(tomb(&s, k).next_leaf, next);
        assert_eq!(tomb(&s, k).slot, None);
    }
    // A damaged one: its record, its item, both.
    drop(s.into_parts());
    let ats: Vec<usize> = [(fmt::KEY, 3), (fmt::ITEM, 4), (fmt::KEY, 5), (fmt::ITEM, 5)].iter().map(|(k, i)| head(&w, *k, *i).0).collect();
    for at in ats {
        w.borrow_mut().damage(at + 3);
    }
    let mut s = restart(&w, 2);
    // Key 3's record and key 5's are damaged: the floors of their third commit, the last whole one; key 4's
    // item alone is, its record still gives the fourth.
    for (k, next) in [(3u8, lo() + 3), (4, lo() + 4), (5, lo() + 3)] {
        assert_eq!(s.release(&pubkey_hash(&item(k + 1).pubkey)), Ok(()));
        assert_eq!((s.key(k), s.item(k)), (None, None));
        assert_eq!(tomb(&s, k).next_leaf, next, "the highest floors that still read");
    }
    // A stranger's hash, and that of a key released before: `Value`, and nothing is written.
    let (before_steps, before_regs) = { let w = w.borrow(); (w.steps, w.regs) };
    assert_eq!(s.release(&[1; 32]), Err(CommitError::Value));
    assert_eq!(s.release(&pubkey_hash(&item(2).pubkey)), Err(CommitError::Value));
    assert_eq!({ let w = w.borrow(); (w.steps, w.regs) }, (before_steps, before_regs), "nothing is written");
    // Another key in its old slot by now, with both heads of that slot damaged too.
    s.commit_new_key(1, &item(30), &record(lo(), 0), 0).unwrap();
    drop(s.into_parts());
    for at in [head(&w, fmt::KEY, 1).0, head(&w, fmt::ITEM, 1).0] {
        w.borrow_mut().damage(at);
    }
    let mut s = restart(&w, 2);
    let before = { let w = w.borrow(); (w.steps, w.regs, w.counter) };
    assert_eq!(s.release(&pubkey_hash(&item(2).pubkey)), Err(CommitError::Value));
    assert_eq!({ let w = w.borrow(); (w.steps, w.regs, w.counter) }, before, "nothing is written");
    // The damaged key in the slot now goes by its hash.
    assert_eq!(s.release(&pubkey_hash(&item(30).pubkey)), Ok(()));
    assert_eq!((s.key(1), s.item(1)), (None, None));
    drop(s.into_parts());
    // Two slots with all four heads damaged: each hash empties its own slot, and the other one stays damaged with
    // its tombstone as it was.
    w.borrow_mut().unreadable.iter_mut().for_each(|u| *u = false);
    let mut s = restart(&w, 2);
    s.commit_new_key(7, &item(8), &record(lo(), 0), 0).unwrap();
    s.commit_new_key(8, &item(9), &record(lo(), 0), 0).unwrap();
    drop(s.into_parts());
    for at in [head(&w, fmt::KEY, 7).0, head(&w, fmt::ITEM, 7).0, head(&w, fmt::KEY, 8).0, head(&w, fmt::ITEM, 8).0] {
        w.borrow_mut().damage(at + 1);
    }
    let mut s = restart(&w, 2);
    let t8 = tomb(&s, 8);
    assert_eq!(s.release(&pubkey_hash(&item(8).pubkey)), Ok(()));
    assert_eq!((s.key(7), s.item(7)), (None, None));
    assert_eq!(s.key(8).map(|k| k.phase), Some(Phase::FrozenDamage));
    assert_eq!(tomb(&s, 8), t8);
    assert_eq!(s.release(&pubkey_hash(&item(9).pubkey)), Ok(()));
    assert_eq!((s.key(8), s.item(8)), (None, None));
    // `commit_new_key` then takes another key in that slot and refuses the released one.
    assert_eq!(s.commit_new_key(7, &item(8), &record(lo(), 0), 0), Err(CommitError::Value));
    s.commit_new_key(7, &item(40), &record(lo(), 0), 0).unwrap();
    let before: Vec<Tombstone> = s.board().unwrap().tombstones.iter().flatten().copied().collect();
    // A wipe afterwards keeps the tombstone and its floors; the others are byte for byte as before.
    assert_eq!(s.wipe(&[7; 32]), Ok(()));
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    s.idle(600_000);
    s.provision(&identity(2), &blob(100), &board()).unwrap();
    let after: Vec<Tombstone> = s.board().unwrap().tombstones.iter().flatten().copied().collect();
    assert_eq!(after.len(), before.len());
    for (a, b) in after.iter().zip(before.iter()) {
        assert_eq!((a.pubkey_hash, a.next_leaf, a.marks), (b.pubkey_hash, b.next_leaf, b.marks));
        assert_eq!(a.s_in, 1);
        assert_eq!(a.slot, None);
    }
}

/// The case of t3_t9.rs with a cut `commit_start` as the first record: after the next commit the key is still `Cold` with its
/// old `s_in`.
#[test]
fn a_cut_commit_start_leaves_the_key_cold() {
    let (w, s) = provisioned_cold();
    drop(s.into_parts());
    let good = w.borrow().snap();
    let base = w.borrow().steps;
    let mut s = restart(&w, 2);
    s.commit_start(1, &KeyRecord::new(0), 3).unwrap();
    let kinds = w.borrow().since(&good);
    let bump = kinds.iter().position(|k| *k == StepKind::Bump).unwrap();
    w.borrow_mut().restore(&good);
    drop(s.into_parts());
    // The start's records landed; the manifest behind them didn't.
    let mut s = open(&w, 2);
    w.borrow_mut().cut_at(base + bump as u64 - 1, Mode::Before);
    assert!(s.commit_start(1, &KeyRecord::new(0), 3).is_err());
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!((s.key(1).map(|k| k.phase), tomb(&s, 1).s_in, tomb(&s, 1).next_leaf), (Some(Phase::Cold), 2, 0));
    after_cut(&mut s);
    // The marks of the stored record stay: the cut start's floors are not the key's.
    let mut cold = cold(lo() + 9);
    cold.marks.att_target_next = 20;
    assert_eq!(s.commit_key(1, &cold), Ok(cold));
    assert_eq!((s.key(1).map(|k| (k.phase, k.next_leaf)), tomb(&s, 1).s_in), (Some((Phase::Cold, lo() + 9)), 2));
    drop(s.into_parts());
    assert_eq!(restart(&w, 2).key(1), Some(&cold));
}

/// The in-flight entry against the stored one (I1): a new entry only at the stored next leaf, which moves on by one; the
/// entry that stands only forward. Everything else is `Value` with nothing written.
#[test]
fn an_entry_only_at_the_next_leaf_and_only_forward() {
    use solo_api::records::{InFlight, KeyRecord, Stage};
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    let lo = item(1).range.lo;
    s.commit_new_key(0, &item(1), &record(lo, 0), 0).unwrap();
    let with = |r: &KeyRecord, next_leaf: u32, f: InFlight| {
        let mut r = *r;
        (r.next_leaf, r.in_flight) = (next_leaf, Some(f));
        r
    };
    let open = |e: u32, m: u8, r0: Option<u8>| InFlight { e, m: [m; 40], r0: r0.map(|b| [b; 20]), stage: Stage::Open };
    let at = |f: InFlight, stage: Stage| InFlight { stage, ..f };
    let refused = |s: &mut Solo, r: KeyRecord, why: &str| {
        let before = (w.borrow().regs, w.borrow().counter);
        assert_eq!(s.commit_key(0, &r), Err(CommitError::Value), "{why}");
        assert_eq!((w.borrow().regs, w.borrow().counter), before, "{why}: nothing written");
    };
    // Three leaves used.
    let mut r = *s.key(0).unwrap();
    for e in lo..lo + 3 {
        r = s.commit_key(0, &with(&r, e + 1, open(e, 1, None))).unwrap();
        r = s.commit_key(0, &with(&r, e + 1, at(open(e, 1, None), Stage::Used))).unwrap();
    }
    let e = lo + 3;
    refused(&mut s, with(&r, e, open(e - 2, 2, None)), "a used leaf");
    refused(&mut s, with(&r, e + 1, open(e - 2, 2, None)), "a used leaf, the next one moved");
    refused(&mut s, with(&r, e - 1, open(e - 2, 2, None)), "a used leaf, the next one behind it");
    refused(&mut s, with(&r, e + 1, at(open(e, 2, None), Stage::Used)), "a new entry that is used already");
    refused(&mut s, with(&r, e, open(e - 1, 1, None)), "the entry that is used, open again");
    refused(&mut s, with(&r, e + 2, open(e + 1, 2, None)), "a leaf left out");
    refused(&mut s, with(&r, e, open(e, 2, None)), "the next leaf not moved on");
    refused(&mut s, with(&r, e + 1, open(e, 2, Some(7))), "an R0 before the leaf is written down");
    r = s.commit_key(0, &with(&r, e + 1, open(e, 2, None))).unwrap();
    refused(&mut s, with(&r, e + 1, open(e, 3, Some(7))), "another message at the open leaf");
    refused(&mut s, with(&r, e + 1, at(open(e, 2, None), Stage::Committed { c: 5 })), "a counter without an R0");
    refused(&mut s, with(&r, e + 1, at(open(e, 2, Some(7)), Stage::Committed { c: 5 })), "the R0 only with the counter");
    refused(&mut s, with(&r, e + 9, open(e, 2, Some(7))), "the next leaf moved with no new entry");
    r = s.commit_key(0, &with(&r, e + 1, open(e, 2, Some(7)))).unwrap();
    refused(&mut s, with(&r, e + 1, open(e, 2, Some(8))), "another R0");
    refused(&mut s, with(&r, e + 1, at(open(e, 2, Some(8)), Stage::Committed { c: 5 })), "another R0 with the counter");
    r = s.commit_key(0, &with(&r, e + 1, at(open(e, 2, Some(7)), Stage::Committed { c: 5 }))).unwrap();
    refused(&mut s, with(&r, e + 1, at(open(e, 2, Some(7)), Stage::Committed { c: 6 })), "another counter");
    refused(&mut s, with(&r, e + 1, open(e, 2, Some(7))), "open again");
    // The same entry again, as an anomaly's commit has it.
    r.anomalies += 1;
    r = s.commit_key(0, &r).unwrap();
    r = s.commit_key(0, &with(&r, e + 1, at(open(e, 2, Some(7)), Stage::Used))).unwrap();
    refused(&mut s, with(&r, e + 1, at(open(e, 2, Some(7)), Stage::Committed { c: 5 })), "a counter after the end");
}

/// An occasional entry commits and reads back; each still-refused case of the write primitive is `Value`.
#[test]
fn an_occasional_entry_commits_and_the_rest_is_refused() {
    use solo_api::records::{InFlight, KeyRecord, Stage};
    use solo_api::OCCASIONAL_COUNT;
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    s.commit_new_key(0, &item(1), &record(lo(), 0), 0).unwrap();
    let refused = |s: &mut Solo, r: KeyRecord, why: &str| {
        let before = (w.borrow().regs, w.borrow().counter);
        assert_eq!(s.commit_key(0, &r), Err(CommitError::Value), "{why}");
        assert_eq!((w.borrow().regs, w.borrow().counter), before, "{why}: nothing written");
    };
    let mut r = *s.key(0).unwrap();
    let occ = |e: u32, stage: Stage, r0: Option<u8>| InFlight { e, m: [9; 40], r0: r0.map(|b| [b; 20]), stage };
    let mut next = r;
    next.occasional[0] = 7;
    next.occasional_len = 1;
    next.in_flight = Some(occ(7, Stage::Used, None));
    r = s.commit_key(0, &next).unwrap();
    assert_eq!((r.occasional[0], r.occasional_len, r.in_flight, r.next_leaf), (7, 1, next.in_flight, lo()));
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.key(0).map(|k| (k.occasional[0], k.occasional_len)), Some((7, 1)));
    r = *s.key(0).unwrap();
    let mut bad = r;
    bad.in_flight = Some(occ(8, Stage::Open, None));
    bad.occasional[1] = 8;
    bad.occasional_len = 2;
    refused(&mut s, bad, "an occasional entry that is Open");
    bad.in_flight = Some(occ(8, Stage::Committed { c: 1 }, Some(1)));
    refused(&mut s, bad, "an occasional entry that is Committed");
    bad.in_flight = Some(occ(8, Stage::Used, Some(1)));
    refused(&mut s, bad, "an occasional entry with an R0");
    bad = r;
    bad.next_leaf += 1;
    bad.in_flight = Some(occ(8, Stage::Used, None));
    bad.occasional[1] = 8;
    bad.occasional_len = 2;
    refused(&mut s, bad, "a changed next_leaf");
    bad = r;
    bad.in_flight = Some(occ(OCCASIONAL_COUNT, Stage::Used, None));
    bad.occasional[1] = OCCASIONAL_COUNT;
    bad.occasional_len = 2;
    refused(&mut s, bad, "a leaf at OCCASIONAL_COUNT");
    bad = r;
    bad.in_flight = Some(occ(7, Stage::Used, None));
    bad.occasional[1] = 7;
    bad.occasional_len = 2;
    refused(&mut s, bad, "a leaf already in the history");
    bad = r;
    bad.occasional_len = 0;
    refused(&mut s, bad, "a history that shrinks");
    bad = r;
    bad.occasional[0] = 8;
    refused(&mut s, bad, "a history that changes");
    bad = r;
    bad.occasional[1] = 8;
    bad.occasional_len = 2;
    refused(&mut s, bad, "a history that grows without its entry");
    bad = r;
    bad.recovered = true;
    refused(&mut s, bad, "a changed recovered");
    bad = r;
    bad.next_leaf += 1;
    bad.in_flight = Some(InFlight { e: lo(), m: [1; 40], r0: None, stage: Stage::Used });
    refused(&mut s, bad, "a GENERAL entry that enters as Used");
    bad = r;
    bad.in_flight = Some(occ(8, Stage::Used, None));
    refused(&mut s, bad, "a new occasional entry with the history unchanged");
    bad = r;
    bad.in_flight = Some(occ(8, Stage::Used, None));
    bad.occasional[1] = 9;
    bad.occasional_len = 2;
    refused(&mut s, bad, "leaf 9 appended instead of 8");
    bad = r;
    bad.in_flight = Some(occ(8, Stage::Used, None));
    bad.occasional[0] = 6;
    bad.occasional[1] = 8;
    bad.occasional_len = 2;
    refused(&mut s, bad, "8 appended and the first leaf changed");
    // The occasional entry stands: a later commit that keeps it, history unchanged, is every other step.
    let mut keep = r;
    keep.anomalies += 1;
    r = s.commit_key(0, &keep).unwrap();
    assert_eq!((r.occasional[0], r.occasional_len, r.in_flight), (7, 1, keep.in_flight));
    // A key that arrived Cold and went through commit_start, as Recover does: a new occasional entry is refused.
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    s.commit_new_key(0, &item(1), &cold(0), 0).unwrap();
    let mut start = *s.key(0).unwrap();
    (start.phase, start.recovered) = (Phase::Active, true);
    let rec = s.commit_start(0, &start, 0).unwrap();
    assert!(rec.recovered);
    let mut bad = rec;
    bad.occasional[0] = 8;
    bad.occasional_len = 1;
    bad.in_flight = Some(InFlight { e: 8, m: [9; 40], r0: None, stage: Stage::Used });
    let before = (w.borrow().regs, w.borrow().counter);
    assert_eq!(s.commit_key(0, &bad), Err(CommitError::Value), "a new occasional entry on a recovered key");
    assert_eq!((w.borrow().regs, w.borrow().counter), before, "a new occasional entry on a recovered key: nothing written");
}
