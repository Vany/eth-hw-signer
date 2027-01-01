//! Second part: a damaged key through a compaction, a `release` and a wipe; an abandoned wipe; `s_in` through the
//! eras; a read error that appears only while a compaction copies.
// Each test file uses a part of the shared world.
#[allow(dead_code)]
mod common;
use common::fmt;
use common::*;

fn ten_keys() -> (Rc<RefCell<World>>, Solo) {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    for k in 0..10u8 {
        s.commit_new_key(k, &item(k + 1), &record(1 << 20, 0), 0).unwrap();
        for step in 1..=3u32 {
            s.commit_key(k, &record(1 << 20, step)).unwrap();
        }
    }
    (w, s)
}

fn head(w: &Rc<RefCell<World>>, kind: u8, id: u8) -> usize {
    let w = w.borrow();
    let (heads, _, _, _) = fmt::read_manifest(&w, w.regs[1] as usize - 1).unwrap();
    heads.iter().find(|(k, i, _, _)| *k == kind && *i == id).map(|(_, _, a, _)| usize::from(*a)).unwrap()
}

/// Board commits until the next one compacts.
fn nearly_full(w: &Rc<RefCell<World>>, s: &mut Solo) {
    loop {
        let off = w.borrow().regs[0] as usize & 0xFFFF;
        if off + 770 > 8192 {
            return;
        }
        s.commit_board(&board()).unwrap();
    }
}

/// Board commits until the manifest lies in another segment.
fn compact_once(w: &Rc<RefCell<World>>, s: &mut Solo) {
    let seg = w.borrow().regs[1] / 8192;
    while w.borrow().regs[1] / 8192 == seg {
        s.commit_board(&board()).unwrap();
    }
}

fn tomb<'a>(s: &'a Solo, k: u8) -> Tombstone {
    *s.board().unwrap().tombstones.iter().flatten().find(|t| t.pubkey_hash == pubkey_hash(&item(k + 1).pubkey)).unwrap()
}

/// A damaged key survives a compaction as damaged, the others go on; its kind 7 record keeps the floors of its record.
#[test]
fn a_damaged_key_survives_a_compaction() {
    let (w, s) = ten_keys();
    drop(s.into_parts());
    let at = head(&w, fmt::KEY, 4);
    w.borrow_mut().damage(at + 7);
    let mut s = restart(&w, 2);
    assert_eq!(s.key(4).map(|k| k.phase), Some(Phase::FrozenDamage));
    compact_once(&w, &mut s);
    assert_eq!(s.state(), BoardState::Ready);
    // Its head is a kind 7 record now, with the head's own `seq` and the kept floors of its record.
    let at7 = head(&w, fmt::KEY, 4);
    {
        let w = w.borrow();
        assert_eq!((fmt::header(&w, at7).unwrap().0, fmt::header(&w, at7).unwrap().2), (fmt::DAMAGED, 5));
        let body: Vec<u8> = (1..6).flat_map(|i| w.word(at7 + i)).collect();
        // The newest record is the damaged one: the floors come from the last complete one.
        let rec = record(1 << 20, 2);
        let want = fmt::damaged_key_body(Some(&pubkey_hash(&item(5).pubkey)), rec.next_leaf, &rec.marks);
        assert_eq!(&body[..want.len()], &want[..]);
    }
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(s.key(4).map(|k| k.phase), Some(Phase::FrozenDamage));
    for k in (0..10u8).filter(|k| *k != 4) {
        assert_eq!(s.key(k), Some(&record(1 << 20, 3)));
    }
    // The others go on.
    assert_eq!(s.commit_key(5, &record(1 << 20, 4)).unwrap().next_leaf, (1 << 20) + 4);
    // A wipe afterwards has its tombstone, with its `s_in` and the exact floors of its record.
    assert_eq!(s.wipe(&[7; 32]), Ok(()));
    let b = s.board();
    assert!(b.is_none());
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::AwaitProvisioning);
    s.idle(600_000);
    drop(s.into_parts());
    let wiped = { let w = w.borrow(); fmt::read_manifest(&w, w.regs[1] as usize - 1).unwrap().3 };
    let body = {
        let w = w.borrow();
        let n = fmt::header(&w, usize::from(wiped)).unwrap().2;
        (1..n + 1).flat_map(|i| w.word(usize::from(wiped) + i)).collect::<Vec<u8>>()
    };
    let hash = pubkey_hash(&item(5).pubkey);
    let at = (0..K_TOMB).map(|i| 32 + i * 87).find(|&o| body[o] == 1 && body[o + 1..o + 33] == hash).unwrap();
    let s_in = u64::from_be_bytes(body[at + 33..at + 41].try_into().unwrap());
    let next_leaf = u32::from_be_bytes(body[at + 43..at + 47].try_into().unwrap());
    // Its `s_in` from the arrival, the floors of its last complete record, and no slot.
    assert_eq!((s_in, next_leaf, body[at + 41]), (18, (1 << 20) + 2, 0));
}

/// A `release` of a damaged key gives its tombstone the floors of its highest complete record, also after a compaction
/// erased every record that is no head.
#[test]
fn release_of_a_damaged_key() {
    let (w, s) = ten_keys();
    let mut s = s;
    for step in 4..=8u32 {
        s.commit_key(4, &record(1 << 20, step)).unwrap();
    }
    let hash = pubkey_hash(&item(5).pubkey);
    drop(s.into_parts());
    let at = head(&w, fmt::KEY, 4);
    w.borrow_mut().damage(at + 2);
    let mut s = restart(&w, 2);
    assert_eq!(s.release(&hash), Ok(()));
    assert_eq!((s.key(4), s.item(4)), (None, None));
    let t = tomb(&s, 4);
    // The record of the eighth commit is the damaged one: the floors are those of the seventh.
    assert_eq!((t.slot, t.next_leaf, t.marks.block_slot_next), (None, (1 << 20) + 7, 7 * 12));
    drop(s.into_parts());
    let s = restart(&w, 2);
    assert_eq!(tomb(&s, 4), t);
}

/// An abandoned wiped record, damaged or half erased, beside newer commits: `Ready`.
#[test]
fn an_abandoned_wiped_record_beside_newer_commits() {
    let (w, s) = ten_keys();
    drop(s.into_parts());
    let base = w.borrow().steps;
    let mut s = open(&w, 2);
    // The wipe is cut before `Last`: inside its record.
    w.borrow_mut().cut_at(base + 60, Mode::Nothing);
    assert_eq!(s.wipe(&[7; 32]), Err(CommitError::Flash));
    drop(s.into_parts());
    let spare_seg = (0..4).find(|s| (w.borrow().regs[2] >> (4 * s)) & 0xF == 3).unwrap();
    let spare_base = spare_seg * 8192;
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(s.next_admin(), None);
    assert_eq!(s.key(4), Some(&record(1 << 20, 3)));
    s.commit_key(4, &record(1 << 20, 4)).unwrap();
    drop(s.into_parts());
    // Damaged, and half erased.
    let w2 = w.borrow();
    let spare_words: Vec<usize> = (spare_base..spare_base + 400).filter(|&a| w2.word(a) != BLANK).collect();
    assert!(!spare_words.is_empty());
    drop(w2);
    w.borrow_mut().damage(spare_words[0]);
    let s = restart(&w, 2);
    assert_eq!((s.state(), s.next_admin()), (BoardState::Ready, None));
    drop(s.into_parts());
    w.borrow_mut().unreadable.iter_mut().for_each(|u| *u = false);
    for a in spare_base..spare_base + 8192 {
        w.borrow_mut().words[a] = garbage(a as u64);
    }
    let s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
}

/// `s_in` differs for every arrival and every start of a cold copy, and is above 1; after a provisioning every tombstone
/// has 1, no slot and its old floors.
#[test]
fn s_in_through_the_eras() {
    let (_w, s) = ten_keys();
    let mut s = s;
    s.commit_new_key(10, &item(11), &cold(1 << 20), 0).unwrap();
    s.commit_start(10, &KeyRecord::new(0), 0).unwrap();
    let mut all = (0..10u8).map(|k| tomb(&s, k).s_in).collect::<Vec<_>>();
    all.push(tomb(&s, 10).s_in);
    assert_eq!(all.last(), Some(&43), "the start's own seq");
    for (i, a) in all.iter().enumerate() {
        assert!(*a > 1);
        assert!(all[..i].iter().all(|b| b != a), "every s_in differs");
    }
    s.wipe(&[7; 32]).unwrap();
    s.idle(600_000);
    s.provision(&identity(2), &blob(100), &board()).unwrap();
    let b = s.board().unwrap();
    for k in 0..10u8 {
        let t = b.tombstones.iter().flatten().find(|t| t.pubkey_hash == pubkey_hash(&item(k + 1).pubkey)).unwrap();
        assert_eq!((t.s_in, t.slot, t.next_leaf), (1, None, (1 << 20) + 3));
    }
}

/// A read error of the board or the identity record that begins at any read of a commit that compacts, its survey and
/// its copy included: `Frozen(Damage)`, the old segment stays, and a restart is `Ready`. The boot check says `Factory`
/// when it is the only identity record.
#[test]
fn a_read_error_only_while_a_compaction_copies() {
    for kind in [fmt::BOARD, fmt::IDENTITY] {
        let (w, mut s) = ten_keys();
        nearly_full(&w, &mut s);
        drop(s.into_parts());
        let at = head(&w, kind, 0);
        let good = w.borrow().snap();
        // Failed commits: at the boot check, at the survey, at the copy.
        let mut failed = [0, 0, 0];
        for skip in 0.. {
            assert!(skip < 100, "{kind}: a commit without a fault never came");
            w.borrow_mut().restore(&good);
            let mut s = open(&w, 2);
            w.borrow_mut().fail_reads_after(at, skip);
            let (programs, erases) = { let w = w.borrow(); (w.programs, w.erases) };
            let r = s.commit_board(&board());
            if r.is_ok() {
                assert_ne!(w.borrow().regs[1] / 8192, good.regs[1] / 8192, "the commit compacted");
                break;
            }
            let copying = w.borrow().programs > programs;
            let place = if copying { 2 } else { usize::from(skip > 0) };
            let state = if kind == fmt::IDENTITY && place == 0 { BoardState::Factory } else { BoardState::Frozen(Freeze::Damage) };
            assert_eq!(r, Err(CommitError::State(state)), "kind {kind} skip {skip}");
            assert_eq!((w.borrow().regs[1], w.borrow().erases), (good.regs[1], erases), "kind {kind} skip {skip}");
            failed[place] += 1;
            drop(s.into_parts());
            let s = restart(&w, 2);
            assert_eq!(s.state(), BoardState::Ready, "kind {kind} skip {skip}");
            for k in 0..10u8 {
                assert_eq!(s.key(k), Some(&record(1 << 20, 3)));
            }
        }
        assert!(failed.iter().all(|n| *n > 0), "kind {kind}: the boot check, the survey and the copy each met the error: {failed:?}");
    }
}

/// A read error that appears only while a compaction copies a key's newest record, with its item whole and with its
/// item damaged before: the kind 7 record has the floors of that newest record, not of the one before; so has the
/// tombstone after a `release` and after a wipe.
#[test]
fn a_read_error_only_while_a_compaction_copies_a_key() {
    /// Eight commits on key 4, then a start whose fifth read of the record's first word fails: the compaction's
    /// own look at the head, after the boot's read of it, the commit's boot check, and the gathering scan's two.
    fn start_with_fault(w: &Rc<RefCell<World>>, item_damaged: bool) -> Solo {
        {
            let mut s = restart(w, 2);
            for step in 4..=8u32 {
                s.commit_key(4, &record(1 << 20, step)).unwrap();
            }
            nearly_full(w, &mut s);
        }
        let (key_at, item_at) = (head(w, fmt::KEY, 4), head(w, fmt::ITEM, 4));
        if item_damaged {
            w.borrow_mut().damage(item_at + 1);
        }
        w.borrow_mut().restart();
        w.borrow_mut().fail_read_numbered(key_at, 4);
        open(w, 2)
    }
    for item_damaged in [false, true] {
        let (w, s) = ten_keys();
        drop(s.into_parts());
        let mut s = start_with_fault(&w, item_damaged);
        s.commit_board(&board()).unwrap();
        assert_eq!(w.borrow().regs[1] / 8192, 2, "the compaction was made");
        assert_eq!(s.key(4).map(|k| k.phase), Some(Phase::FrozenDamage));
        // The kind 7 record carries the floors of the eighth commit, the newest.
        let at7 = head(&w, fmt::KEY, 4);
        {
            let w = w.borrow();
            assert_eq!(fmt::header(&w, at7).unwrap().0, fmt::DAMAGED);
            let body: Vec<u8> = (1..6).flat_map(|i| w.word(at7 + i)).collect();
            let rec = record(1 << 20, 8);
            assert_eq!(&body[..78], &fmt::damaged_key_body(Some(&pubkey_hash(&item(5).pubkey)), rec.next_leaf, &rec.marks)[..]);
        }
        // So has the tombstone after a release.
        assert_eq!(s.release(&pubkey_hash(&item(5).pubkey)), Ok(()));
        assert_eq!(tomb(&s, 4).next_leaf, (1 << 20) + 8);
        // And after a wipe.
        let (w, s) = ten_keys();
        drop(s.into_parts());
        let mut s = start_with_fault(&w, item_damaged);
        s.commit_board(&board()).unwrap();
        assert_eq!(s.wipe(&[7; 32]), Ok(()));
        drop(s.into_parts());
        let mut s = restart(&w, 2);
        s.idle(600_000);
        s.provision(&identity(2), &blob(100), &board()).unwrap();
        assert_eq!(tomb(&s, 4).next_leaf, (1 << 20) + 8);
    }
}

/// A key whose newest record is damaged after commits, in a segment without room for the set twice, so that
/// `release` itself compacts: the tombstone has the floors of the last whole commit, not those of the arrival, after a
/// cut at each step and a second `release` too.
#[test]
fn release_that_compacts() {
    let (w, s) = ten_keys();
    let mut s = s;
    for step in 4..=8u32 {
        s.commit_key(4, &record(1 << 20, step)).unwrap();
    }
    nearly_full(&w, &mut s);
    drop(s.into_parts());
    let (key_at, item_at) = (head(&w, fmt::KEY, 4), head(&w, fmt::ITEM, 4));
    w.borrow_mut().damage(key_at + 1);
    w.borrow_mut().damage(item_at + 1);
    let good = w.borrow().snap();
    let release = |s: &mut Solo| s.release(&pubkey_hash(&item(5).pubkey));
    let start = || {
        w.borrow_mut().restore(&good);
        w.borrow_mut().damage(key_at + 1);
        w.borrow_mut().damage(item_at + 1);
        open(&w, 2)
    };
    let mut s = start();
    assert_eq!(release(&mut s), Ok(()));
    assert_eq!(w.borrow().regs[1] / 8192, 2, "the release compacted");
    assert_eq!((s.key(4), s.item(4), tomb(&s, 4).next_leaf), (None, None, (1 << 20) + 7));
    // A cut at each step, those of the compaction and of its erase included; then the same release again.
    let kinds = w.borrow().since(&good);
    assert!(kinds.contains(&StepKind::Erase));
    for (n, kind) in kinds.iter().enumerate() {
        for mode in Mode::of(*kind) {
            let mut s = start();
            w.borrow_mut().cut_at(good.steps + n as u64, *mode);
            let _ = release(&mut s);
            drop(s.into_parts());
            let mut s = restart(&w, 2);
            after_cut(&mut s);
            let done = s.key(4).is_none();
            assert_eq!(release(&mut s), if done { Err(CommitError::Value) } else { Ok(()) }, "step {n} {mode:?}");
            assert_eq!((s.key(4), s.item(4), tomb(&s, 4).slot, tomb(&s, 4).next_leaf), (None, None, None, (1 << 20) + 7), "step {n} {mode:?}");
        }
    }
}
