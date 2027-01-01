//! Old copies of the flash, put back later: never `Ready` unless byte-equal to the current heads; with the
//! registers and the counter at 0, never `Ready`.
// Each test file uses a part of the shared world.
#[allow(dead_code)]
mod common;
use common::fmt;
use common::*;

fn lo() -> u32 {
    1 << 20
}

/// A shorter script; the world keeps every word it programmed, in order.
fn script() -> Rc<RefCell<World>> {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    s.commit_new_key(0, &item(1), &record(lo(), 0), 0).unwrap();
    for step in 1..=2u32 {
        s.commit_key(0, &record(lo(), step)).unwrap();
    }
    s.commit_board(&board()).unwrap();
    assert_eq!(w.borrow().erases, 0, "the words alone give every state of the flash");
    w
}

/// The current heads: the newest manifest and every record it names, with their words.
fn current_heads(w: &Rc<RefCell<World>>) -> Vec<(usize, Vec<[u8; 16]>)> {
    let w = w.borrow();
    let (heads, _, _, _) = fmt::read_manifest(&w, w.regs[1] as usize - 1).unwrap();
    let mut ats = vec![w.regs[1] as usize - 1];
    ats.extend(heads.iter().map(|(_, _, a, _)| usize::from(*a)));
    ats.into_iter().map(|at| (at, (0..fmt::header(&w, at).unwrap().2 + 2).map(|i| w.word(at + i)).collect())).collect()
}

/// Whether a copy holds the current heads byte for byte.
fn heads_equal(heads: &[(usize, Vec<[u8; 16]>)], copy: &[[u8; 16]]) -> bool {
    heads.iter().all(|(at, words)| words.iter().enumerate().all(|(i, word)| copy[at + i] == *word))
}

/// The flash as it was after each word of the script, half-written sets included.
#[test]
fn old_copies_are_never_current() {
    let w = script();
    let heads = current_heads(&w);
    let (regs, counter, landed) = { let w = w.borrow(); (w.regs, w.counter, w.landed.clone()) };
    assert!(landed.len() > 1000);
    let mut copy = vec![BLANK; WORDS];
    let mut equal = 0;
    for (n, (at, word)) in landed.iter().enumerate() {
        copy[*at] = *word;
        // With the registers and the counter as they are now.
        w.borrow_mut().words.clone_from(&copy);
        w.borrow_mut().regs = regs;
        w.borrow_mut().counter = counter;
        let same = heads_equal(&heads, &copy);
        assert_eq!(restart(&w, 2).state() == BoardState::Ready, same, "word {n}");
        equal += same as usize;
        // Registers and counter at 0.
        w.borrow_mut().words.clone_from(&copy);
        w.borrow_mut().regs = [0; 4];
        w.borrow_mut().counter = 0;
        assert_ne!(restart(&w, 2).state(), BoardState::Ready, "a copy with the registers at 0 is current, word {n}");
    }
    assert_eq!(equal, 1, "only the last word completes the current heads");
}
