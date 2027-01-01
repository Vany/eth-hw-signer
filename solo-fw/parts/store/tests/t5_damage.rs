//! Damage. An unreadable word in each word of every kind of record and what the boot makes of it; a damaged key through a
//! compaction, a wipe and its tombstone; the wiped record of R; an abandoned wipe; `s_in` through the eras.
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

fn heads(w: &Rc<RefCell<World>>) -> Vec<(u8, u8, usize)> {
    let w = w.borrow();
    let (heads, _, _, _) = fmt::read_manifest(&w, w.regs[1] as usize - 1).unwrap();
    heads.iter().map(|(k, i, a, _)| (*k, *i, usize::from(*a))).collect()
}

fn undamage(w: &Rc<RefCell<World>>) {
    w.borrow_mut().unreadable.iter_mut().for_each(|u| *u = false);
}

/// What the boot makes of an unreadable word in a record: for every word of it.
fn each_word(w: &Rc<RefCell<World>>, at: usize, check: impl Fn(&mut Solo)) {
    let words = fmt::header(&w.borrow(), at).unwrap().2 + 2;
    for i in 0..words {
        w.borrow_mut().damage(at + i);
        let mut s = restart(w, 2);
        check(&mut s);
        undamage(w);
    }
    assert_eq!(restart(w, 2).state(), BoardState::Ready);
}

#[test]
fn an_unreadable_word_in_each_word_of_a_key_record() {
    let (w, s) = ten_keys();
    drop(s.into_parts());
    let (_, _, at) = heads(&w).into_iter().find(|(k, i, _)| *k == fmt::KEY && *i == 4).unwrap();
    each_word(&w, at, |s| {
        assert_eq!(s.state(), BoardState::Ready);
        assert_eq!(s.key(4).map(|k| k.phase), Some(Phase::FrozenDamage));
        assert_eq!(s.item(4), Some(&item(5)));
        for k in (0..10u8).filter(|k| *k != 4) {
            assert_eq!(s.key(k), Some(&record(1 << 20, 3)));
        }
        assert_eq!(s.commit_key(4, &record(1 << 20, 4)), Err(CommitError::Value));
    });
}

#[test]
fn an_unreadable_word_in_each_word_of_an_item() {
    let (w, s) = ten_keys();
    drop(s.into_parts());
    let (_, _, at) = heads(&w).into_iter().find(|(k, i, _)| *k == fmt::ITEM && *i == 4).unwrap();
    each_word(&w, at, |s| {
        assert_eq!(s.state(), BoardState::Ready);
        assert_eq!(s.item(4), None);
        assert_eq!(s.key(4).map(|k| (k.phase, k.next_leaf)), Some((Phase::FrozenDamage, (1 << 20) + 3)));
        assert_eq!(s.commit_key(4, &record(1 << 20, 4)), Err(CommitError::Value));
    });
}

#[test]
fn an_unreadable_word_in_each_word_of_the_board_record() {
    let (w, s) = ten_keys();
    drop(s.into_parts());
    let (_, _, at) = heads(&w).into_iter().find(|(k, _, _)| *k == fmt::BOARD).unwrap();
    each_word(&w, at, |s| {
        assert_eq!((s.state(), s.board()), (BoardState::Frozen(Freeze::Damage), None));
        assert_eq!(s.key(4), Some(&record(1 << 20, 3)));
    });
}

#[test]
fn an_unreadable_word_in_each_word_of_the_identity() {
    let (w, s) = ten_keys();
    drop(s.into_parts());
    let (_, _, at) = heads(&w).into_iter().find(|(k, _, _)| *k == fmt::IDENTITY).unwrap();
    each_word(&w, at, |s| {
        assert_eq!((s.state(), s.identity()), (BoardState::Factory, None));
        assert_eq!(s.board().map(|b| b.ceilings), Some([0; K_MAX]));
    });
}

#[test]
fn an_unreadable_word_in_each_word_of_the_manifest() {
    let (w, s) = ten_keys();
    drop(s.into_parts());
    let at = w.borrow().regs[1] as usize - 1;
    each_word(&w, at, |s| {
        assert_eq!(s.state(), BoardState::Frozen(Freeze::Damage));
        assert_eq!((s.identity().map(|i| (i.board_id, i.rdp_level)), s.key(4)), (Some((identity(1).board_id, 2)), None));
    });
}

/// R's wiped record unreadable while an identity record still reads: `Frozen(Damage)`, no bump and no erase before
/// that; a new wipe is the way out.
#[test]
fn an_unreadable_word_in_each_word_of_the_wiped_record() {
    let (w, s) = ten_keys();
    let mut s = s;
    // The first identity's segment keeps its record: its erase fails.
    w.borrow_mut().erase_fail = vec![0];
    assert_eq!(s.wipe(&[7; 32]), Ok(()));
    drop(s.into_parts());
    let wiped = { let w = w.borrow(); fmt::read_manifest(&w, w.regs[1] as usize - 1).unwrap().3 };
    let good = w.borrow().snap();
    let words = fmt::header(&w.borrow(), usize::from(wiped)).unwrap().2 + 2;
    for i in 0..words {
        w.borrow_mut().restore(&good);
        w.borrow_mut().damage(usize::from(wiped) + i);
        let (steps, counter, regs) = { let w = w.borrow(); (w.steps, w.counter, w.regs) };
        let mut s = restart(&w, 2);
        assert_eq!(s.state(), BoardState::Frozen(Freeze::Damage), "word {i}");
        let w2 = w.borrow();
        assert_eq!((w2.steps, w2.counter, w2.regs), (steps, counter, regs), "no bump and no erase before that");
        drop(w2);
        // A new wipe is the way out.
        w.borrow_mut().erase_fail = Vec::new();
        assert_eq!(s.wipe(&[8; 32]), Ok(()), "word {i}");
        assert_eq!(s.next_admin(), Some([8; 32]));
        drop(s.into_parts());
    }
    let mut s = restart(&w, 2);
    s.idle(600_000);
    assert_eq!(s.provision(&identity(2), &blob(100), &board()), Ok(()));
}
