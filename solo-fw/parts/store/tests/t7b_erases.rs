//! Second part: abandoned and cut wipes, one test each; a compaction cut again and again; three compactions.
// Each test file uses a part of the shared world.
#[allow(dead_code)]
mod common;
use common::fmt;
use common::*;

fn lo() -> u32 {
    1 << 20
}

fn keys(s: &mut Solo, n: u8) {
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    for k in 0..n {
        s.commit_new_key(k, &item(k + 1), &record(lo(), 0), 0).unwrap();
        for step in 1..=3u32 {
            s.commit_key(k, &record(lo(), step)).unwrap();
        }
    }
}

fn seg_state(w: &Rc<RefCell<World>>, seg: usize) -> u32 {
    (w.borrow().regs[2] >> (4 * seg)) & 0xF
}

/// A wipe cut right before `Last`: its record and its manifest are whole. With `fault`, the start it runs on has
/// one word unreadable. Gives the segment it wrote into.
fn cut_wipe_before_last(w: &Rc<RefCell<World>>, fault: Option<usize>) -> usize {
    let good = w.borrow().snap();
    let start = |w: &Rc<RefCell<World>>| {
        w.borrow_mut().restart();
        if let Some(at) = fault {
            w.borrow_mut().fail_reads(at, 1);
        }
        open(w, 2)
    };
    let base = w.borrow().steps;
    let before: Vec<u32> = (0..4).map(|sg| seg_state(w, sg)).collect();
    let mut s = start(w);
    s.wipe(&[7; 32]).unwrap();
    let kinds = w.borrow().since(&good);
    let bump = kinds.iter().position(|k| *k == StepKind::Bump).unwrap();
    assert_eq!(kinds[bump - 1], StepKind::Register);
    w.borrow_mut().restore(&good);
    drop(s.into_parts());
    let mut s = start(w);
    w.borrow_mut().cut_at(base + bump as u64 - 1, Mode::Before);
    assert!(s.wipe(&[7; 32]).is_err());
    drop(s.into_parts());
    w.borrow_mut().restart();
    // The segment the wipe wrote into is `erasing` now, and wasn't before.
    (0..4).find(|sg| seg_state(w, *sg) == 3 && before[*sg] != 3).unwrap()
}

/// `provision` answers `RetryLater` while a segment waits: idle past the wait, then it works.
fn provision_eventually(s: &mut Solo, id: &Identity, blob: &[u8]) {
    for _ in 0..4 {
        if s.provision(id, blob, &board()) == Ok(()) {
            return;
        }
        s.idle(600_000);
    }
    panic!("provisioning never worked: {:?}", s.state());
}

/// Power came back, and on this start one word doesn't read.
fn restart_with_fault(w: &Rc<RefCell<World>>, at: usize) -> Solo {
    w.borrow_mut().restart();
    w.borrow_mut().fail_reads(at, 1);
    open(w, 2)
}

/// All complete records in the flash: (address, kind, seq, words).
fn records(w: &Rc<RefCell<World>>) -> Vec<(usize, u8, u64, usize)> {
    let w = w.borrow();
    let mut out = Vec::new();
    let mut at = 0;
    while at < WORDS {
        if let Some((kind, _, words)) = fmt::header(&w, at) {
            let end = at + words + 2;
            if end <= (at / 8192 + 1) * 8192 && end <= WORDS {
                let bytes: Vec<u8> = (0..words + 2).flat_map(|i| w.word(at + i)).collect();
                let covered: Vec<u8> = bytes[..16 * (words + 1) + 12].to_vec();
                if fmt::crc32(&covered) == u32::from_be_bytes(bytes[16 * (words + 1) + 12..16 * (words + 2)].try_into().unwrap()) {
                    out.push((at, kind, u64::from_be_bytes(w.word(at)[8..16].try_into().unwrap()), words));
                    at = end;
                    continue;
                }
            }
        }
        at += 1;
    }
    out
}

/// A read error freezes, a wipe is cut before `Last`, the next start is `Ready`: `Next` is unchanged and commits work
/// at once, behind the last one in the old segment and never into the spare; after the wait the spare is erased.
#[test]
fn a_read_error_and_a_cut_wipe() {
    let w = world();
    let mut s = restart(&w, 2);
    keys(&mut s, 2);
    let manifest_at = w.borrow().regs[1] as usize - 1;
    w.borrow_mut().fail_reads(manifest_at, 1);
    assert_eq!(s.commit_key(0, &record(lo(), 4)), Err(CommitError::State(BoardState::Frozen(Freeze::Damage))));
    let next = w.borrow().regs[0];
    assert_eq!(cut_wipe_before_last(&w, None), 1);
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(w.borrow().regs[0], next, "`Next` is unchanged");
    let last = w.borrow().regs[1];
    assert_eq!(s.commit_key(0, &record(lo(), 4)), Ok(record(lo(), 4)));
    let regs = w.borrow().regs;
    assert_eq!((regs[1] / 8192, regs[0] / 8192), (0, 0), "behind the last one in the old segment");
    assert!(regs[1] > last);
    assert_eq!(seg_state(&w, 1), 3, "the spare is the abandoned wipe's, never written again");
    let erases = w.borrow().erases;
    s.idle(600_000);
    assert_eq!((w.borrow().erases, seg_state(&w, 1)), (erases + 16, 1), "after the wait the spare is erased");
    s.commit_key(1, &record(lo(), 4)).unwrap();
    s.commit_board(&board()).unwrap();
    drop(s.into_parts());
    let s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!((s.key(0), s.key(1)), (Some(&record(lo(), 4)), Some(&record(lo(), 4))));
}

/// The same with the manifest unreadable while the wipe ran, so that it wrote outside the spare; then a key arrives
/// and signs, and registers and counter are lost before the wait is over: never `Ready`.
#[test]
fn a_cut_wipe_outside_the_spare_then_the_registers_lost() {
    let w = world();
    let mut s = restart(&w, 2);
    keys(&mut s, 2);
    assert_eq!(cut_wipe_before_last(&w, None), 1, "the first cut wipe lands in the spare");
    drop(s.into_parts());
    let manifest_at = w.borrow().regs[1] as usize - 1;
    // On this start the manifest doesn't read: the board freezes and the spare isn't known.
    let s = restart_with_fault(&w, manifest_at);
    assert_eq!(s.state(), BoardState::Frozen(Freeze::Damage));
    drop(s.into_parts());
    let target = cut_wipe_before_last(&w, Some(manifest_at));
    assert_ne!(target, 1, "outside the spare");
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready, "the manifest reads again");
    s.commit_new_key(2, &item(3), &record(lo(), 0), 0).unwrap();
    assert_eq!(s.commit_key(2, &record(lo(), 1)), Ok(record(lo(), 1)));
    drop(s.into_parts());
    w.borrow_mut().lose_registers();
    let mut s = restart(&w, 2);
    assert_ne!(s.state(), BoardState::Ready, "never Ready");
    // What follows is a freeze, or a wipe and a provisioning after which no tombstone has an `s_in` other than 1.
    if let BoardState::Frozen(_) = s.state() {
        assert_eq!(s.wipe(&[7; 32]), Ok(()));
    }
    assert_eq!(s.state(), BoardState::AwaitProvisioning);
    provision_eventually(&mut s, &identity(2), &blob(100));
    let b = s.board().unwrap();
    assert!(b.tombstones.iter().flatten().all(|t| t.s_in == 1 && t.slot.is_none()));
    assert!(b.tombstones.iter().flatten().any(|t| t.pubkey_hash == pubkey_hash(&item(3).pubkey)));
}

/// `Last` = 0 with the last manifest damaged and the one before it whole: the wipe's tombstones have the floors of
/// the newest readable key record, not those of the older manifest.
#[test]
fn last_zero_with_the_last_manifest_damaged() {
    let w = world();
    let mut s = restart(&w, 2);
    keys(&mut s, 1);
    s.commit_key(0, &record(lo(), 5)).unwrap();
    s.commit_key(0, &record(lo(), 6)).unwrap();
    let last = w.borrow().regs[1] as usize - 1;
    w.borrow_mut().damage(last + 1);
    w.borrow_mut().lose_registers();
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Frozen(Freeze::CounterLost));
    assert_eq!(s.key(0), Some(&record(lo(), 5)), "the heads are those of the manifest before");
    assert_eq!(s.wipe(&[7; 32]), Ok(()));
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::AwaitProvisioning);
    provision_eventually(&mut s, &identity(2), &blob(100));
    let t = s.board().unwrap().tombstones[0].unwrap();
    assert_eq!((t.next_leaf, t.marks.block_slot_next), (lo() + 6, 6 * 12));
}

/// A wipe's record complete, its identity's segment still waiting for its erase, one read error on the next start,
/// a second wipe cut before `Last`: the first one resumes, and `provision` answers `RetryLater` until every segment
/// but its own is erased; afterwards, registers lost, the board is never `Ready`.
#[test]
fn a_second_wipe_cut_before_last() {
    let w = world();
    let mut s = restart(&w, 2);
    keys(&mut s, 2);
    // The identity's segment keeps its record: its erase fails during the wipe.
    w.borrow_mut().erase_fail = vec![0];
    assert_eq!(s.wipe(&[7; 32]), Ok(()));
    let first = w.borrow().regs[1];
    let wipe_at = w.borrow().regs[1] as usize - 1;
    drop(s.into_parts());
    w.borrow_mut().erase_fail = Vec::new();
    let s = restart_with_fault(&w, wipe_at);
    assert_eq!(s.state(), BoardState::Frozen(Freeze::Damage), "the identity record still reads");
    let counter = w.borrow().counter;
    drop(s.into_parts());
    let second = cut_wipe_before_last(&w, Some(wipe_at));
    assert_ne!(second, first as usize / 8192);
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::AwaitProvisioning, "the first one resumes");
    assert_eq!(w.borrow().counter, counter, "its bumps were done");
    assert_eq!(s.provision(&identity(2), &blob(100), &board()), Err(CommitError::RetryLater));
    s.idle(600_000);
    for sg in 0..4 {
        assert_eq!(seg_state(&w, sg), if sg == first as usize / 8192 { 3 } else { 1 }, "segment {sg}");
    }
    assert_eq!(s.provision(&identity(2), &blob(100), &board()), Ok(()));
    drop(s.into_parts());
    w.borrow_mut().lose_registers();
    let s = restart(&w, 2);
    assert_ne!(s.state(), BoardState::Ready, "never Ready: {:?}", s.state());
}

/// A wipe cut in each of its erases: the next start does what may run at once, `idle` the rest after the wait, then
/// provisioning works.
#[test]
fn a_wipe_cut_in_each_of_its_erases() {
    let w = world();
    let mut s = restart(&w, 2);
    keys(&mut s, 2);
    drop(s.into_parts());
    let good = w.borrow().snap();
    let mut s = restart(&w, 2);
    s.wipe(&[7; 32]).unwrap();
    let kinds = w.borrow().since(&good);
    drop(s.into_parts());
    let erases: Vec<usize> = kinds.iter().enumerate().filter(|(_, k)| **k == StepKind::Erase).map(|(i, _)| i).collect();
    assert_eq!(erases.len(), 16, "the segment that held the log");
    for n in &erases {
        for mode in Mode::of(StepKind::Erase) {
            w.borrow_mut().restore(&good);
            let mut s = open(&w, 2);
            w.borrow_mut().cut_at(*n as u64, *mode);
            // With `EraseDone` the page is whole and the wipe goes on to its `Ok`, whatever the erases do.
            let r = s.wipe(&[7; 32]);
            drop(s.into_parts());
            let mut s = restart(&w, 2);
            assert_eq!(s.state(), BoardState::AwaitProvisioning, "step {n} {mode:?} {r:?}");
            provision_eventually(&mut s, &identity(2), &blob(100));
        }
    }
}

/// After a wipe and a provisioning commits work at once, also across the next compaction, while the wiped record's
/// segment still waits.
#[test]
fn commits_right_after_a_provisioning() {
    let w = world();
    let mut s = restart(&w, 2);
    keys(&mut s, 2);
    assert_eq!(s.wipe(&[7; 32]), Ok(()));
    let wiped_seg = w.borrow().regs[1] / 8192;
    assert_eq!(s.provision(&identity(2), &blob(100), &board()), Ok(()));
    assert_eq!(s.commit_new_key(0, &item(1), &record(lo(), 0), 0), Err(CommitError::Value), "the old key's tombstone refuses it");
    assert_eq!(s.commit_new_key(0, &item(50), &record(lo(), 0), 0), Ok(()));
    assert_eq!(s.commit_key(0, &record(lo(), 1)), Ok(record(lo(), 1)));
    let seg = w.borrow().regs[1] / 8192;
    while w.borrow().regs[1] / 8192 == seg {
        s.commit_board(&board()).unwrap();
    }
    assert_eq!(seg_state(&w, wiped_seg as usize), 3, "the wiped record's segment still waits");
    drop(s.into_parts());
    assert_eq!(restart(&w, 2).state(), BoardState::Ready);
}

/// A compaction cut, a restart, `idle` past the wait, a commit, a wipe: no record from before the wipe can be read.
#[test]
fn nothing_from_before_the_wipe_reads() {
    let w = world();
    let mut s = restart(&w, 2);
    keys(&mut s, 4);
    // Nearly full: the next board commit compacts; cut inside the copy.
    while w.borrow().regs[0] as usize & 0xFFFF < 8192 - 2 * 400 {
        s.commit_board(&board()).unwrap();
    }
    drop(s.into_parts());
    let base = w.borrow().steps;
    let mut s = open(&w, 2);
    w.borrow_mut().cut_at(base + 300, Mode::Garbage(1));
    assert!(s.commit_board(&board()).is_err());
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    s.idle(600_000);
    assert_eq!(s.commit_key(0, &record(lo(), 4)), Ok(record(lo(), 4)));
    assert_eq!(s.wipe(&[7; 32]), Ok(()));
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    s.idle(600_000);
    s.idle(600_000);
    let wipe_seq = u64::from_be_bytes(w.borrow().word(w.borrow().regs[1] as usize - 1)[8..16].try_into().unwrap());
    assert!(records(&w).iter().all(|(_, _, seq, _)| *seq >= wipe_seq), "every record still readable is the wipe's or newer");
    assert_eq!(s.key(0), None);
}

/// Three compactions use three different segments.
#[test]
fn three_compactions_use_three_segments() {
    let w = world();
    let mut s = restart(&w, 2);
    keys(&mut s, 2);
    let mut segments = vec![w.borrow().regs[1] / 8192];
    while segments.len() < 4 {
        s.commit_board(&board()).unwrap();
        let last = w.borrow().regs[1] / 8192;
        if last != *segments.last().unwrap() {
            segments.push(last);
        }
    }
    assert_eq!((&segments[1..]).iter().collect::<std::collections::HashSet<_>>().len(), 3);
}

/// With 20 keys and the longest blob, one compaction cut again and again: no write crosses a segment's end, and it
/// succeeds once the power stays.
#[test]
fn a_compaction_cut_again_and_again() {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(IDENTITY_BLOB_MAX), &board()).unwrap();
    for k in 0..20u8 {
        s.commit_new_key(k, &item(k + 1), &record(lo(), 0), 0).unwrap();
    }
    while w.borrow().regs[0] as usize & 0xFFFF < 8192 - 2 * 400 {
        s.commit_board(&board()).unwrap();
    }
    drop(s.into_parts());
    let good = w.borrow().snap();
    let mut s = restart(&w, 2);
    s.commit_board(&board()).unwrap();
    let kinds = w.borrow().since(&good);
    drop(s.into_parts());
    for (n, kind) in kinds.iter().enumerate() {
        for mode in Mode::of(*kind) {
            w.borrow_mut().restore(&good);
            let mut s = open(&w, 2);
            w.borrow_mut().cut_at(n as u64, *mode);
            let _ = s.commit_board(&board());
            drop(s.into_parts());
            for (at, _, _, words) in records(&w) {
                assert!(at % 8192 + words + 2 <= 8192, "step {n}: a record crosses a segment's end");
            }
            let mut s = restart(&w, 2);
            assert!(matches!(s.state(), BoardState::Ready), "step {n} {mode:?}");
            s.idle(600_000);
            s.commit_board(&board()).unwrap();
            for k in 0..20u8 {
                assert_eq!(s.key(k), Some(&record(lo(), 0)));
            }
        }
    }
}
