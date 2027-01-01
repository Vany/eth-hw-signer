//! The counter. Stuck, jumping by two, falling; two lower before a commit; `ANCHOR_END`, where `release` still works.
// Each test file uses a part of the shared world.
#[allow(dead_code)]
mod common;
use common::fmt;
use common::*;

fn lo() -> u32 {
    1 << 20
}

/// Rewrites the newest manifest's `A_rec`, so that a counter set by hand matches it.
fn set_a_rec(w: &Rc<RefCell<World>>, a_rec: u32) {
    let (at, bytes, seq) = {
        let w = w.borrow();
        let at = w.regs[1] as usize - 1;
        let words = fmt::header(&w, at).unwrap().2;
        let body: Vec<u8> = (1..words + 1).flat_map(|i| w.word(at + i)).collect::<Vec<u8>>()[..16 * words].to_vec();
        (at, body, u64::from_be_bytes(w.word(at)[8..16].try_into().unwrap()))
    };
    fmt::put(&mut w.borrow_mut(), at, &fmt::frame(fmt::MANIFEST, 0, &bytes, seq, a_rec));
}

/// Board commits until the next one compacts: its set no longer fits twice.
fn nearly_full(w: &Rc<RefCell<World>>, s: &mut Solo) {
    while (w.borrow().regs[0] as usize & 0xFFFF) + 770 <= 8192 {
        s.commit_board(&board()).unwrap();
    }
}

fn provisioned() -> (Rc<RefCell<World>>, Solo) {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    s.commit_new_key(0, &item(1), &record(lo(), 0), 0).unwrap();
    (w, s)
}

/// The fault shows at that call, when `bump` returns it, and nothing is returned as committed.
#[test]
fn a_counter_that_does_not_step_at_a_commit() {
    for mode in [BumpMode::Stuck, BumpMode::Jump, BumpMode::Fall] {
        let (w, s) = provisioned();
        let mut s = s;
        w.borrow_mut().bump_mode = Some(mode);
        assert_eq!(s.commit_key(0, &record(lo(), 1)), Err(CommitError::State(BoardState::Frozen(Freeze::CounterFault))), "{mode:?}");
        assert_eq!(s.commit_key(0, &record(lo(), 1)), Err(CommitError::State(BoardState::Frozen(Freeze::CounterFault))));
        assert_eq!(s.commit_board(&board()), Err(CommitError::State(BoardState::Frozen(Freeze::CounterFault))));
        // The record was written and read back before the bump: the manifest names it; the board isn't `Ready`.
        assert_ne!(s.state(), BoardState::Ready);
    }
}

#[test]
fn a_counter_that_does_not_step_at_a_provisioning() {
    let w = world();
    let mut s = restart(&w, 2);
    w.borrow_mut().bump_mode = Some(BumpMode::Stuck);
    assert_eq!(s.provision(&identity(1), &blob(100), &board()), Err(CommitError::State(BoardState::Frozen(Freeze::CounterFault))));
    assert_eq!(s.provision(&identity(1), &blob(100), &board()), Err(CommitError::State(BoardState::Frozen(Freeze::CounterFault))));
    assert_eq!(w.borrow().non_blank(), 0, "nothing was written: the first bump already failed");
    for mode in [BumpMode::Jump, BumpMode::Fall] {
        let w = world();
        w.borrow_mut().counter = O;
        let mut s = restart(&w, 2);
        // No bump is needed before the write; the one after it misbehaves.
        w.borrow_mut().bump_mode = Some(mode);
        assert_eq!(s.provision(&identity(1), &blob(100), &board()), Err(CommitError::State(BoardState::Frozen(Freeze::CounterFault))), "{mode:?}");
    }
}

#[test]
fn a_counter_that_does_not_step_at_a_wipe() {
    let (w, s) = provisioned();
    let mut s = s;
    for mode in [BumpMode::Stuck, BumpMode::Jump, BumpMode::Fall] {
        w.borrow_mut().bump_mode = Some(mode);
        assert_eq!(s.wipe(&[7; 32]), Err(CommitError::State(BoardState::Frozen(Freeze::CounterFault))), "{mode:?}");
        w.borrow_mut().bump_mode = None;
        assert_eq!(s.state(), BoardState::Frozen(Freeze::CounterFault));
    }
    // A resumed wipe: cut inside its bumps; the next start bumps again, and the bump fails.
    drop(s.into_parts());
    let (w, s) = provisioned();
    let mut s = s;
    let good = w.borrow().snap();
    s.wipe(&[7; 32]).unwrap();
    let bumps: Vec<usize> = w.borrow().since(&good).iter().enumerate().filter(|(_, k)| **k == StepKind::Bump).map(|(i, _)| i).collect();
    assert!(bumps.len() >= 2);
    let n = bumps[1];
    w.borrow_mut().restore(&good);
    drop(s.into_parts());
    let base = w.borrow().steps;
    let mut s = open(&w, 2);
    w.borrow_mut().cut_at(base + n as u64, Mode::Before);
    assert!(s.wipe(&[7; 32]).is_err());
    drop(s.into_parts());
    w.borrow_mut().bump_mode = Some(BumpMode::Stuck);
    let s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Frozen(Freeze::CounterFault), "a resumed wipe with a stuck counter");
}

/// The last bump of a wipe jumps by two, restart, `Frozen(OldStore)`, a second wipe, provision: every tombstone is
/// still there with its floors, and `commit_new_key` refuses each of those keys.
#[test]
fn the_last_bump_of_a_wipe_jumps_by_two() {
    let (w, s) = provisioned();
    let mut s = s;
    s.commit_new_key(1, &item(2), &cold(lo()), 0).unwrap();
    s.commit_key(0, &record(lo(), 4)).unwrap();
    let good = w.borrow().snap();
    let base = w.borrow().steps;
    s.wipe(&[7; 32]).unwrap();
    let bumps: Vec<usize> = w.borrow().since(&good).iter().enumerate().filter(|(_, k)| **k == StepKind::Bump).map(|(i, _)| i).collect();
    w.borrow_mut().restore(&good);
    drop(s.into_parts());
    let last_bump = base + *bumps.last().unwrap() as u64;
    let mut s = open(&w, 2);
    w.borrow_mut().cut_at(last_bump, Mode::After);
    // Only the last bump jumps: the ones before it are honest.
    w.borrow_mut().bump_skip = bumps.len() as u32 - 1;
    w.borrow_mut().bump_mode = Some(BumpMode::Jump);
    assert_eq!(s.wipe(&[7; 32]), Err(CommitError::State(BoardState::Frozen(Freeze::CounterFault))));
    drop(s.into_parts());
    w.borrow_mut().bump_mode = None;
    w.borrow_mut().bump_skip = 0;
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Frozen(Freeze::OldStore));
    assert_eq!(s.wipe(&[7; 32]), Ok(()));
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::AwaitProvisioning);
    for _ in 0..4 {
        if s.provision(&identity(2), &blob(100), &board()).is_ok() {
            break;
        }
        s.idle(600_000);
    }
    let b = *s.board().unwrap();
    assert_eq!(b.tombstones.iter().flatten().count(), 2);
    for (k, next) in [(1u8, lo() + 4), (2, lo())] {
        let t = b.tombstones.iter().flatten().find(|t| t.pubkey_hash == pubkey_hash(&item(k).pubkey)).unwrap();
        assert_eq!((t.s_in, t.slot, t.next_leaf), (1, None, next));
        assert_eq!(s.commit_new_key(0, &item(k), &record(lo(), 0), 0), Err(CommitError::Value));
    }
}

/// The counter reads two or more lower before a commit: `Frozen(CounterLost)`.
#[test]
fn the_counter_lowered_before_a_commit() {
    let (w, s) = provisioned();
    let mut s = s;
    let c = w.borrow().counter;
    w.borrow_mut().counter = c - 2;
    assert_eq!(s.commit_key(0, &record(lo(), 1)), Err(CommitError::State(BoardState::Frozen(Freeze::CounterLost))));
    assert_eq!(s.state(), BoardState::Frozen(Freeze::CounterLost));
}

/// At `ANCHOR_END`: `CounterWorn`, also when it is reached by the compaction of this very commit.
#[test]
fn anchor_end() {
    let (w, s) = provisioned();
    let mut s = s;
    // In a segment without room: the compaction of this very commit reaches `ANCHOR_END`.
    nearly_full(&w, &mut s);
    let c = w.borrow().counter;
    w.borrow_mut().counter = ANCHOR_END;
    assert_eq!(s.commit_key(0, &record(lo(), 1)), Err(CommitError::CounterWorn));
    assert_eq!(s.commit_board(&board()), Err(CommitError::CounterWorn));
    assert_eq!(s.state(), BoardState::Ready);
    // One below: the compaction is made, its bump reaches `ANCHOR_END`, and the commit behind it is refused.
    w.borrow_mut().counter = ANCHOR_END - 1;
    set_a_rec(&w, ANCHOR_END - 1);
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    let regs = w.borrow().regs;
    // A board commit, whose set needs the compaction.
    assert_eq!(s.commit_board(&board()), Err(CommitError::CounterWorn));
    assert_eq!(w.borrow().regs[1] / 8192, 2, "the compaction itself was made");
    assert_eq!(w.borrow().counter, ANCHOR_END);
    assert_ne!(w.borrow().regs[0], regs[0]);
    drop(s.into_parts());
    let s = restart(&w, 2);
    assert_eq!((s.state(), s.key(0)), (BoardState::Ready, Some(&record(lo(), 0))));
    let _ = c;
}

/// `release` still works at `ANCHOR_END`, with a compaction and without, up to `live + 3` = `u32::MAX`; one higher
/// it is `CounterWorn` and nothing is written.
#[test]
fn release_still_works_at_anchor_end() {
    for compacting in [false, true] {
        let (w, s) = provisioned();
        let mut s = s;
        s.commit_new_key(1, &item(2), &record(lo(), 0), 0).unwrap();
        if compacting {
            nearly_full(&w, &mut s);
        }
        let seg_before = w.borrow().regs[1] / 8192;
        drop(s.into_parts());
        w.borrow_mut().counter = u32::MAX - 3;
        set_a_rec(&w, u32::MAX - 3);
        let mut s = restart(&w, 2);
        assert_eq!(s.state(), BoardState::Ready, "compacting {compacting}");
        assert_eq!(s.release(&pubkey_hash(&item(1).pubkey)), Ok(()), "compacting {compacting}");
        assert_eq!(w.borrow().regs[1] / 8192 != seg_before, compacting, "the compaction happened iff asked");
        assert_eq!((s.key(0), s.item(0)), (None, None));
        // Two bumps with a compaction behind it, one without.
        assert_eq!(w.borrow().counter, if compacting && w.borrow().regs[1] / 8192 != seg_before { u32::MAX - 1 } else { u32::MAX - 2 });
        assert_eq!(s.commit_key(1, &record(lo(), 1)), Err(CommitError::CounterWorn), "only release works there");
        drop(s.into_parts());
        let s = restart(&w, 2);
        assert_eq!(s.state(), BoardState::Ready, "compacting {compacting}: after a restart");
        assert_eq!((s.key(0), s.key(1)), (None, Some(&record(lo(), 0))));
    }
    let (w, s) = provisioned();
    drop(s.into_parts());
    w.borrow_mut().counter = u32::MAX - 2;
    set_a_rec(&w, u32::MAX - 2);
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    let before = w.borrow().snap();
    assert_eq!(s.release(&pubkey_hash(&item(1).pubkey)), Err(CommitError::CounterWorn));
    let now = w.borrow();
    assert_eq!((&now.words, now.regs, now.counter, now.steps), (&before.words, before.regs, before.counter, before.steps), "nothing is written");
}

/// The fake `Retained` holds `Cuts` with the other registers; a boot reads it back.
#[test]
fn cuts_lives_in_the_retained_registers() {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    assert_eq!(w.borrow().regs[3], 0);
    w.borrow_mut().regs[3] = 4;
    drop(s.into_parts());
    let s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(s.pacing(), (4, 16_000));
    drop(s.into_parts());
    assert_eq!(w.borrow().regs[3], 4);
}
