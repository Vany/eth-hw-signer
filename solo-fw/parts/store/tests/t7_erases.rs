//! Erases. None before the wait but the ones §6.5 allows; one try per segment and start; an erase that always fails;
//! `idle` on a frozen board changes nothing; abandoned and cut wipes.
// Each test file uses a part of the shared world.
#[allow(dead_code)]
mod common;
use common::fmt;
use common::*;

fn lo() -> u32 {
    1 << 20
}

fn keys(_w: &Rc<RefCell<World>>, s: &mut Solo, n: u8) {
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    for k in 0..n {
        s.commit_new_key(k, &item(k + 1), &record(lo(), 0), 0).unwrap();
        for step in 1..=3u32 {
            s.commit_key(k, &record(lo(), step)).unwrap();
        }
    }
}

fn seg_state(w: &Rc<RefCell<World>>, seg: usize) -> u8 {
    ((w.borrow().regs[2] >> (4 * seg)) & 0xF) as u8
}

#[test]
fn no_erase_before_the_wait_but_the_named_ones() {
    let w = world();
    let mut s = restart(&w, 2);
    keys(&w, &mut s, 2);
    assert_eq!(w.borrow().erases, 0, "a fresh board erases nothing");
    s.idle(599_999);
    assert_eq!(w.borrow().erases, 0);
    // Board commits until a compaction: its old segment is erased at once, 16 pages.
    let seg = w.borrow().regs[1] / 8192;
    while w.borrow().regs[1] / 8192 == seg {
        s.commit_board(&board()).unwrap();
    }
    assert_eq!(w.borrow().erases, 16);
    s.idle(600_000);
    assert_eq!(w.borrow().erases, 16, "nothing else waits");
    s.idle(600_000);
    assert_eq!(w.borrow().erases, 16, "one try per segment and start");
    // A wipe: the spare is erased already; the other segments are erased at once.
    assert_eq!(s.wipe(&[7; 32]), Ok(()));
    assert_eq!(w.borrow().erases, 16 + 16, "the segment that holds the log");
    assert_eq!((seg_state(&w, 0), seg_state(&w, 1), seg_state(&w, 2), seg_state(&w, 3)), (1, 3, 1, 1));
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::AwaitProvisioning);
    assert_eq!(s.provision(&identity(2), &blob(100), &board()), Ok(()));
    // The wiped record's segment waits: a retired one, erased from idle past the wait.
    assert_eq!(w.borrow().erases, 32);
    s.idle(600_000);
    assert_eq!((w.borrow().erases, seg_state(&w, 1)), (48, 1));
}

/// A compaction whose first try fails stands behind that try, not at the segment's first word: its old segment isn't
/// erased at once but waits for `idle`.
#[test]
fn a_compaction_that_took_two_tries_erases_nothing_at_once() {
    let w = world();
    let mut s = restart(&w, 2);
    keys(&w, &mut s, 2);
    while (w.borrow().regs[0] as usize & 0xFFFF) + 770 <= 8192 {
        s.commit_board(&board()).unwrap();
    }
    let old = w.borrow().regs[1] as usize / 8192;
    w.borrow_mut().fail_programs(1);
    s.commit_board(&board()).unwrap();
    assert_ne!(w.borrow().regs[1] as usize / 8192, old, "a compaction happened");
    assert_eq!((w.borrow().erases, seg_state(&w, old)), (0, 2));
    s.idle(599_999);
    assert_eq!(w.borrow().erases, 0);
    s.idle(600_000);
    assert_eq!((w.borrow().erases, seg_state(&w, old)), (16, 1));
}

#[test]
fn an_erase_that_always_fails_never_blocks_a_ready_board() {
    let w = world();
    let mut s = restart(&w, 2);
    keys(&w, &mut s, 2);
    // The first log segment's first page never erases.
    w.borrow_mut().erase_fail = vec![0];
    let mut segments = vec![w.borrow().regs[1] / 8192];
    for _ in 0..80 {
        s.commit_board(&board()).unwrap();
        let last = w.borrow().regs[1] / 8192;
        if last != *segments.last().unwrap() {
            segments.push(last);
        }
    }
    assert!(segments.len() >= 4, "a ready board with a free segment goes on: {segments:?}");
    assert_eq!(s.stuck_segments(), 1);
    drop(s.into_parts());
    assert_eq!(restart(&w, 2).stuck_segments(), 0, "a new start clears it");
}

/// `RetryLater` when no segment is left: every erase of the three that take the log fails.
#[test]
fn retry_later_when_no_segment_is_left() {
    let w = world();
    let mut s = restart(&w, 2);
    keys(&w, &mut s, 2);
    w.borrow_mut().erase_fail = vec![0, 32, 48];
    let mut segments = vec![w.borrow().regs[1] / 8192];
    let mut r = Ok(());
    for _ in 0..80 {
        r = s.commit_board(&board());
        let last = w.borrow().regs[1] / 8192;
        if last != *segments.last().unwrap() {
            segments.push(last);
        }
        if r == Err(CommitError::RetryLater) {
            break;
        }
    }
    assert_eq!(segments.len(), 3, "two compactions got a segment; the third finds none: {segments:?}");
    assert_eq!(r, Err(CommitError::RetryLater));
    assert_eq!(s.stuck_segments(), 0b0101);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(s.commit_key(0, &record(lo(), 4)), Ok(record(lo(), 4)), "the key in the log still commits");
}

/// `idle` past the wait on every kind of freeze and on `Factory` changes no word and no register.
#[test]
fn idle_on_a_frozen_board_changes_nothing() {
    let cases: Vec<(&str, Box<dyn Fn(&Rc<RefCell<World>>)>)> = vec![
        ("StoreMissing", Box::new(|w: &Rc<RefCell<World>>| {
            w.borrow_mut().counter = 3;
        })),
        ("CounterLost", Box::new(|w: &Rc<RefCell<World>>| {
            let mut s = restart(w, 2);
            s.provision(&identity(1), &blob(100), &board()).unwrap();
            s.commit_new_key(0, &item(1), &record(lo(), 0), 0).unwrap();
            drop(s.into_parts());
            w.borrow_mut().counter = 1;
        })),
        // `Last` = 0 with the identity in one segment and a complete wiped record and its manifest in another.
        ("CounterLost beside a wipe cut before `Last`", Box::new(|w: &Rc<RefCell<World>>| {
            let mut s = restart(w, 2);
            keys(w, &mut s, 1);
            let good = w.borrow().snap();
            s.wipe(&[7; 32]).unwrap();
            let bump = w.borrow().since(&good).iter().position(|k| *k == StepKind::Bump).unwrap() as u64;
            w.borrow_mut().restore(&good);
            let mut s = open(w, 2);
            w.borrow_mut().cut_at(good.steps + bump - 1, Mode::Before);
            assert!(s.wipe(&[7; 32]).is_err());
            assert_eq!(w.borrow().word(8192)[0], fmt::WIPED);
            w.borrow_mut().lose_registers();
            w.borrow_mut().counter = 0;
            assert_eq!(restart(w, 2).state(), BoardState::Frozen(Freeze::CounterLost));
        })),
        ("OldStore", Box::new(|w: &Rc<RefCell<World>>| {
            let mut s = restart(w, 2);
            s.provision(&identity(1), &blob(100), &board()).unwrap();
            drop(s.into_parts());
            let c = w.borrow().counter;
            w.borrow_mut().counter = c + 2;
        })),
        ("Heads", Box::new(|w: &Rc<RefCell<World>>| {
            let mut s = restart(w, 2);
            keys(w, &mut s, 1);
            drop(s.into_parts());
            let at = { let w = w.borrow(); let (heads, _, _, _) = fmt::read_manifest(&w, w.regs[1] as usize - 1).unwrap(); heads[0].2 as usize };
            w.borrow_mut().words[at] = BLANK;
        })),
        ("Damage", Box::new(|w: &Rc<RefCell<World>>| {
            let mut s = restart(w, 2);
            keys(w, &mut s, 1);
            drop(s.into_parts());
            let at = w.borrow().regs[1] as usize - 1;
            w.borrow_mut().damage(at + 2);
        })),
        ("CounterFault", Box::new(|w: &Rc<RefCell<World>>| {
            let mut s = restart(w, 2);
            keys(w, &mut s, 1);
            w.borrow_mut().bump_mode = Some(BumpMode::Jump);
            assert_eq!(s.commit_key(0, &record(lo(), 4)), Err(CommitError::State(BoardState::Frozen(Freeze::CounterFault))));
        })),
        ("Level", Box::new(|w: &Rc<RefCell<World>>| {
            let mut s = restart(w, 1);
            keys(w, &mut s, 1);
        })),
        ("Factory", Box::new(|w: &Rc<RefCell<World>>| {
            let mut s = restart(w, 2);
            keys(w, &mut s, 1);
            drop(s.into_parts());
            let at = { let w = w.borrow(); let (heads, _, _, _) = fmt::read_manifest(&w, w.regs[1] as usize - 1).unwrap(); heads.iter().find(|(k, _, _, _)| *k == fmt::IDENTITY).unwrap().2 as usize };
            w.borrow_mut().damage(at);
        })),
    ];
    for (name, setup) in cases {
        let w = world();
        *w.borrow_mut() = World::new();
        setup(&w);
        let mut s = restart(&w, 2);
        assert!(matches!(s.state(), BoardState::Frozen(_) | BoardState::Factory), "{name}: {:?}", s.state());
        let state = s.state();
        let good = w.borrow().snap();
        let erases = w.borrow().erases;
        s.idle(600_000);
        s.idle(700_000);
        {
            let now = w.borrow();
            assert_eq!(now.words, good.words, "{name}");
            assert_eq!((now.regs, now.counter, now.erases), (good.regs, good.counter, erases), "{name}");
        }
        drop(s.into_parts());
        assert_eq!(restart(&w, 2).state(), state, "{name}: the same after a restart");
    }
}
