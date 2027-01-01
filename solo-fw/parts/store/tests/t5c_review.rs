//! Third part: four cases found in review, and a wipe that finds 65 tombstones.
// Each test file uses a part of the shared world.
#[allow(dead_code)]
mod common;
use common::fmt;
use common::*;

fn with_keys(n: u8) -> (Rc<RefCell<World>>, Solo) {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    for k in 0..n {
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

fn undamage(w: &Rc<RefCell<World>>) {
    w.borrow_mut().unreadable.iter_mut().for_each(|u| *u = false);
}

/// The segment is nearly full: the next board commit compacts.
fn nearly_full(w: &Rc<RefCell<World>>, s: &mut Solo) {
    while w.borrow().regs[0] as usize & 0xFFFF < 8192 - 2 * 400 {
        s.commit_board(&board()).unwrap();
    }
}

/// A cut between a compaction's `Last` and the commit behind it: the next start is `Ready`, not `Frozen(Damage)`.
#[test]
fn a_cut_between_a_compaction_s_last_and_the_next_commit() {
    let (w, s) = with_keys(10);
    let mut s = s;
    nearly_full(&w, &mut s);
    // Where the compaction's `Last` lands: a board commit on a copy of the world shows its steps.
    let good = w.borrow().snap();
    s.commit_board(&board()).unwrap();
    let kinds = w.borrow().since(&good);
    let bump = kinds.iter().position(|k| *k == StepKind::Bump).unwrap();
    assert_eq!(kinds[bump - 1], StepKind::Register);
    w.borrow_mut().restore(&good);
    drop(s.into_parts());
    let base = w.borrow().steps;
    let mut s = open(&w, 2);
    // Right after it: the compaction's `Last` is the newest thing that happened.
    w.borrow_mut().cut_at(base + bump as u64 - 1, Mode::After);
    assert!(s.commit_board(&board()).is_err());
    drop(s.into_parts());
    let regs = w.borrow().regs;
    // The erase at once never ran: the old segment waits for `idle`.
    assert_eq!(regs[2] & 0xF, 2);
    assert_eq!(regs[1] / 8192, 2, "`Last` lies in the new segment");
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready, "`Last` names the compaction's manifest, whole");
    for k in 0..10u8 {
        assert_eq!(s.key(k), Some(&record(1 << 20, 3)));
    }
    assert_eq!(s.commit_key(0, &record(1 << 20, 4)).unwrap().next_leaf, (1 << 20) + 4);
    drop(s.into_parts());
    assert_eq!(restart(&w, 2).state(), BoardState::Ready);
}

/// One word of a wipe's first try fails to program: the second try lands behind it, and its manifest names that one.
#[test]
fn one_failed_program_inside_a_wipe_s_first_try() {
    let (w, s) = with_keys(3);
    let mut s = s;
    w.borrow_mut().fail_programs(1);
    assert_eq!(s.wipe(&[7; 32]), Ok(()));
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::AwaitProvisioning);
    s.idle(600_000);
    assert_eq!(s.provision(&identity(2), &blob(100), &board()), Ok(()));
    let b = s.board().unwrap();
    for k in 0..3u8 {
        let t = b.tombstones.iter().flatten().find(|t| t.pubkey_hash == pubkey_hash(&item(k + 1).pubkey)).unwrap();
        assert_eq!((t.s_in, t.slot, t.next_leaf), (1, None, (1 << 20) + 3));
    }
}

/// A key record damaged before a compaction: the nine others go on, and the next commit doesn't freeze the board.
#[test]
fn a_damaged_key_record_before_a_compaction() {
    let (w, s) = with_keys(10);
    drop(s.into_parts());
    let at = head(&w, fmt::KEY, 0);
    w.borrow_mut().damage(at + 1);
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    nearly_full(&w, &mut s);
    s.commit_board(&board()).unwrap();
    assert_eq!(w.borrow().regs[1] / 8192, 2, "a compaction happened");
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(s.key(0).map(|k| k.phase), Some(Phase::FrozenDamage));
    assert_eq!(s.commit_key(5, &record(1 << 20, 4)), Ok(record(1 << 20, 4)));
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready, "the kind 7 record carries its head's own seq");
    assert_eq!(s.commit_key(6, &record(1 << 20, 4)), Ok(record(1 << 20, 4)));
}

/// The board record, or the newest manifest, reads again only when the wipe is ordered: the tombstones, and which slots
/// are taken, come from the flash, not from RAM. The floors are those of the last commits, not of the arrivals.
#[test]
fn what_reads_again_only_when_the_wipe_is_ordered() {
    for manifest in [false, true] {
        let (w, s) = with_keys(5);
        drop(s.into_parts());
        let at = if manifest { w.borrow().regs[1] as usize - 1 + 1 } else { head(&w, fmt::BOARD, 0) + 50 };
        w.borrow_mut().damage(at);
        let mut s = restart(&w, 2);
        assert_eq!((s.state(), s.board(), s.key(0).is_none()), (BoardState::Frozen(Freeze::Damage), None, manifest));
        undamage(&w);
        assert_eq!(s.wipe(&[7; 32]), Ok(()));
        drop(s.into_parts());
        let mut s = restart(&w, 2);
        s.idle(600_000);
        assert_eq!(s.provision(&identity(2), &blob(100), &board()), Ok(()));
        let b = s.board().unwrap();
        assert_eq!(b.tombstones.iter().flatten().count(), 5);
        for k in 0..5u8 {
            let t = b.tombstones.iter().flatten().find(|t| t.pubkey_hash == pubkey_hash(&item(k + 1).pubkey)).unwrap();
            assert_eq!((t.s_in, t.slot, t.next_leaf, t.marks), (1, None, (1 << 20) + 3, record(1 << 20, 3).marks), "manifest {manifest}");
        }
    }
}

/// Puts key records of `stranger` behind the log's last word, each with its `s_in` and floors, and with `named` a
/// complete manifest that names the last one.
fn strangers(w: &Rc<RefCell<World>>, stranger: &KeyItem, records: &[(u64, u32)], named: bool) {
    let w = &mut *w.borrow_mut();
    let mut at = (w.regs[0] >> 16) as usize * 8192 + (w.regs[0] as usize & 0xFFFF);
    assert!(at % 8192 + 100 <= 8192 && w.word(at) == BLANK);
    for (s_in, leaf) in records {
        let mut floors = record(1 << 20, 0);
        floors.next_leaf = *leaf;
        floors.marks.block_slot_next = u64::from(*leaf);
        fmt::put(w, at, &fmt::frame(fmt::KEY, 19, &fmt::key_body(&pubkey_hash(&stranger.pubkey), *s_in, &floors), 9999, 9999));
        at += 29; // 27 body words + header + final
    }
    if named {
        fmt::put(w, at, &fmt::frame(fmt::MANIFEST, 0, &fmt::manifest_body(&[(fmt::KEY, 19, (at - 29) as u16, 9999)], 0, 0xFF, 0xFFFF), 9999, 9999));
    }
}

/// A wipe that finds 65 tombstones succeeds with 64: one that only a cut tail has goes first; with none of those the
/// one with the lowest `s_in`; a dropped one that turns up again with a higher rank keeps the floors seen before.
#[test]
fn a_wipe_that_finds_65_tombstones() {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    // 64 arrivals, each released: 64 tombstones, no slot.
    for i in 0..64u8 {
        let slot = i % 20;
        assert_eq!(s.commit_new_key(slot, &item(i + 1), &record(1 << 20, 0), 0), Ok(()));
        assert!(s.commit_key(slot, &record(1 << 20, (i as u32 % 7) + 1)).is_ok());
        assert_eq!(s.release(&pubkey_hash(&item(i + 1).pubkey)), Ok(()));
    }
    assert_eq!(s.commit_new_key(0, &item(100), &record(1 << 20, 0), 0), Err(CommitError::Value), "64 tombstones exist: an arrival is refused");
    drop(s.into_parts());
    let good = w.borrow().snap();
    let stranger = item(200);
    let hash = pubkey_hash(&stranger.pubkey);
    // The records, whether a manifest names the last one, and what the tombstones have of the stranger.
    let cases: [(&[(u64, u32)], bool, Option<u32>); 3] =
        [(&[(999, 1 << 30)], false, None), (&[(1, 1 << 30)], true, None), (&[(1, 1 << 30), (5000, 1 << 21)], true, Some(1 << 30))];
    for (records, named, expected) in cases {
        w.borrow_mut().restore(&good);
        strangers(&w, &stranger, records, named);
        w.borrow_mut().lose_registers();
        let mut s = restart(&w, 2);
        assert_eq!(s.state(), BoardState::Frozen(Freeze::CounterLost));
        assert_eq!(s.wipe(&[7; 32]), Ok(()));
        drop(s.into_parts());
        let mut s = restart(&w, 2);
        s.idle(600_000);
        assert_eq!(s.provision(&identity(2), &blob(100), &board()), Ok(()));
        let b = s.board().unwrap();
        assert_eq!(b.tombstones.iter().flatten().count(), 64);
        let find = |h: [u8; 32]| b.tombstones.iter().flatten().find(|t| t.pubkey_hash == h);
        assert_eq!(find(hash).map(|t| (t.next_leaf, t.marks.block_slot_next)), expected.map(|l| (l, u64::from(l))), "{records:?}");
        for i in 0..64u8 {
            let t = find(pubkey_hash(&item(i + 1).pubkey)).map(|t| (t.s_in, t.next_leaf));
            // The first arrival has the lowest `s_in` of the 64: it makes room for a stranger that stays.
            let gone = i == 0 && expected.is_some();
            assert_eq!(t, (!gone).then_some((1, (1 << 20) + u32::from(i % 7) + 1)), "{records:?} item {i}");
        }
    }
}

/// Board commits until the manifest lies in segment `seg`.
fn compact_to(w: &Rc<RefCell<World>>, s: &mut Solo, seg: usize) {
    let mut guard = 0;
    while w.borrow().regs[1] as usize / 8192 != seg {
        s.commit_board(&board()).unwrap();
        guard += 1;
        assert!(guard < 100);
    }
}

/// The wipe never takes the segment of the word `Last` names: a compaction 3 to 0 whose old segment waits, the
/// manifest in 0 unreadable, two wipes cut before `Last` in 1 and 2: the third goes to an abandoned wipe's segment.
#[test]
fn a_wipe_never_erases_the_segment_last_names() {
    let (w, s) = with_keys(2);
    let mut s = s;
    // Three compactions: 0 to 2, 2 to 3, 3 to 0; the last one's erase of 3 is cut before its first page.
    compact_to(&w, &mut s, 2);
    compact_to(&w, &mut s, 3);
    nearly_full(&w, &mut s);
    let good = w.borrow().snap();
    s.commit_board(&board()).unwrap();
    let erase = w.borrow().since(&good).iter().position(|k| *k == StepKind::Erase).unwrap();
    w.borrow_mut().restore(&good);
    drop(s.into_parts());
    let base = w.borrow().steps;
    let mut s = open(&w, 2);
    w.borrow_mut().cut_at(base + erase as u64, Mode::EraseNothing);
    assert!(s.commit_board(&board()).is_err());
    drop(s.into_parts());
    assert_eq!(restart(&w, 2).state(), BoardState::Ready);
    assert_eq!((w.borrow().regs[1] as usize / 8192, w.borrow().regs[2] >> 12 & 0xF), (0, 3));
    // The manifest in 0 is unreadable: the board freezes, and a wipe is the way out.
    let manifest_at = w.borrow().regs[1] as usize - 1;
    w.borrow_mut().damage(manifest_at + 1);
    assert_eq!(restart(&w, 2).state(), BoardState::Frozen(Freeze::Damage));
    // Two wipes, each cut right before `Last`: 1 and 2 hold a complete wiped record each.
    for seg in [1usize, 2] {
        let base = w.borrow().steps;
        let mut s = open(&w, 2);
        // `Segments` := erasing, the record, the manifest: then `Last`.
        let last_write = 1 + (2 + words_of_body(5608)) + (2 + words_of_body(8));
        w.borrow_mut().cut_at(base + last_write as u64, Mode::Before);
        assert!(s.wipe(&[7; 32]).is_err());
        drop(s.into_parts());
        w.borrow_mut().restart();
        assert_eq!((w.borrow().regs[2] >> (4 * seg)) & 0xF, 3, "segment {seg} is erasing with the cut wipe in it");
        assert_eq!(restart(&w, 2).state(), BoardState::Frozen(Freeze::Damage));
    }
    let mut s = restart(&w, 2);
    // The third wipe: no erased segment and none without a complete record; it takes the segment of an abandoned
    // wipe, never the one `Last` names, and gathers the newest floors from the log there.
    assert_eq!(s.wipe(&[7; 32]), Ok(()));
    let target = w.borrow().regs[1] as usize / 8192;
    assert_ne!(target, 0, "the segment of the word `Last` names is not the wipe's target");
    drop(s.into_parts());
    // The wipe's own manifest names its record; the floors come from the newest records, in segment 0.
    let wiped = fmt::read_manifest(&w.borrow(), w.borrow().regs[1] as usize - 1).unwrap().3;
    assert_eq!(usize::from(wiped) / 8192, target);
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::AwaitProvisioning);
    s.idle(600_000);
    s.idle(600_000);
    assert_eq!(s.provision(&identity(2), &blob(100), &board()), Ok(()));
    for k in 0..2u8 {
        let t = s.board().unwrap().tombstones.iter().flatten().find(|t| t.pubkey_hash == pubkey_hash(&item(k + 1).pubkey)).unwrap();
        assert_eq!((t.s_in, t.slot, t.next_leaf), (1, None, (1 << 20) + 3));
    }
}

fn words_of_body(bytes: usize) -> usize {
    (bytes + 15) / 16
}
