//! Each freeze and `Factory`, by its cause and exact value; each commit refused with `State`; the wipe ends each
//! `Frozen`, but where no identity record reads it is refused and writes nothing.
// Each test file uses a part of the shared world.
#[allow(dead_code)]
mod common;
use common::fmt;
use common::*;

fn head_of(w: &Rc<RefCell<World>>, kind: u8, id: u8) -> usize {
    let w = w.borrow();
    let (heads, _, _, _) = fmt::read_manifest(&w, w.regs[1] as usize - 1).unwrap();
    heads.iter().find(|(k, i, _, _)| *k == kind && *i == id).map(|(_, _, a, _)| usize::from(*a)).unwrap()
}

fn provisioned_with_keys() -> (Rc<RefCell<World>>, Solo) {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    s.commit_new_key(0, &item(1), &cold(1 << 20), 0).unwrap();
    s.commit_new_key(1, &item(2), &record(1 << 21, 2), 0).unwrap();
    (w, s)
}

/// Every commit on the board is refused with its state.
fn all_refused(s: &mut Solo, state: BoardState) {
    assert_eq!(s.commit_key(1, &record(1 << 21, 3)), Err(CommitError::State(state)));
    assert_eq!(s.commit_new_key(2, &item(3), &record(1 << 22, 0), 0), Err(CommitError::State(state)));
    assert_eq!(s.commit_start(0, &KeyRecord::new(0), 0), Err(CommitError::State(state)));
    assert_eq!(s.release(&pubkey_hash(&item(2).pubkey)), Err(CommitError::State(state)));
    assert_eq!(s.commit_board(&board()), Err(CommitError::State(state)));
    assert_eq!(s.provision(&identity(9), &blob(1), &board()), Err(CommitError::State(state)));
}

/// The board freezes with `cause`, refuses every commit, and the wipe ends it: `AwaitProvisioning` with the next admin.
fn frozen_and_wiped(w: &Rc<RefCell<World>>, cause: Freeze) {
    let mut s = restart(w, 2);
    assert_eq!(s.state(), BoardState::Frozen(cause), "frozen with {cause:?}");
    all_refused(&mut s, BoardState::Frozen(cause));
    assert_eq!(s.wipe(&[7; 32]), Ok(()), "the wipe ends {cause:?}");
    assert_eq!((s.state(), s.next_admin()), (BoardState::AwaitProvisioning, Some([7; 32])));
}

#[test]
fn counter_lost_below_o_with_records() {
    let (w, s) = provisioned_with_keys();
    drop(s.into_parts());
    w.borrow_mut().counter = 1;
    let s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Frozen(Freeze::CounterLost));
    assert_eq!(s.key(1), Some(&record(1 << 21, 2)));
    drop(s.into_parts());
    frozen_and_wiped(&w, Freeze::CounterLost);
}

#[test]
fn counter_lost_two_steps_below_the_newest_record() {
    let (w, s) = provisioned_with_keys();
    drop(s.into_parts());
    let c = w.borrow().counter;
    w.borrow_mut().counter = c - 2;
    frozen_and_wiped(&w, Freeze::CounterLost);
}

#[test]
fn counter_lost_with_the_registers_gone() {
    let (w, s) = provisioned_with_keys();
    drop(s.into_parts());
    w.borrow_mut().lose_registers();
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Frozen(Freeze::CounterLost));
    let id = s.identity().unwrap();
    assert_eq!((id.board_id, id.admin_hash, id.rdp_level), (identity(1).board_id, identity(1).admin_hash, 2));
    all_refused(&mut s, BoardState::Frozen(Freeze::CounterLost));
    drop(s.into_parts());
    frozen_and_wiped(&w, Freeze::CounterLost);
}

#[test]
fn old_store() {
    let (w, s) = provisioned_with_keys();
    drop(s.into_parts());
    let c = w.borrow().counter;
    w.borrow_mut().counter = c + 2;
    frozen_and_wiped(&w, Freeze::OldStore);
}

#[test]
fn store_missing_refuses_the_wipe_and_writes_nothing() {
    let w = world();
    w.borrow_mut().counter = 3;
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Frozen(Freeze::StoreMissing));
    all_refused(&mut s, BoardState::Frozen(Freeze::StoreMissing));
    let before = w.borrow().steps;
    assert_eq!(s.wipe(&[7; 32]), Err(CommitError::State(BoardState::Frozen(Freeze::StoreMissing))));
    assert_eq!(w.borrow().steps, before);
    assert_eq!(w.borrow().non_blank(), 0);
    drop(s.into_parts());
    assert_eq!(restart(&w, 2).state(), BoardState::Frozen(Freeze::StoreMissing));
}

#[test]
fn heads_blank_and_heads_another() {
    let (w, s) = provisioned_with_keys();
    drop(s.into_parts());
    let key_at = head_of(&w, fmt::KEY, 1);
    let good = w.borrow().snap();
    w.borrow_mut().words[key_at] = BLANK;
    frozen_and_wiped(&w, Freeze::Heads);
    w.borrow_mut().restore(&good);
    // Complete, but another record: an item where the key's record should be.
    let bytes = fmt::frame(fmt::ITEM, 1, &fmt::item_body(&item(2)), 5, 6);
    fmt::put(&mut w.borrow_mut(), key_at, &bytes);
    frozen_and_wiped(&w, Freeze::Heads);
}

#[test]
fn damage_to_the_manifest() {
    let (w, s) = provisioned_with_keys();
    drop(s.into_parts());
    let manifest_at = w.borrow().regs[1] as usize - 1;
    let good = w.borrow().snap();
    w.borrow_mut().damage(manifest_at + 3);
    frozen_and_wiped(&w, Freeze::Damage);
    // Found by a commit on a running board: the same causes as at a start.
    for (identity_too, state) in [(false, BoardState::Frozen(Freeze::Damage)), (true, BoardState::Factory)] {
        w.borrow_mut().restore(&good);
        w.borrow_mut().unreadable.iter_mut().for_each(|u| *u = false);
        let id_at = head_of(&w, fmt::IDENTITY, 0);
        let mut s = restart(&w, 2);
        assert_eq!(s.state(), BoardState::Ready);
        w.borrow_mut().damage(manifest_at + 3);
        if identity_too {
            w.borrow_mut().damage(id_at + 2);
        }
        all_refused(&mut s, state);
        assert_eq!(s.state(), state);
        drop(s.into_parts());
        assert_eq!(restart(&w, 2).state(), state);
    }
}

#[test]
fn damage_to_the_board_record() {
    let (w, s) = provisioned_with_keys();
    drop(s.into_parts());
    let board_at = head_of(&w, fmt::BOARD, 0);
    w.borrow_mut().damage(board_at + 100);
    let s = restart(&w, 2);
    assert_eq!((s.state(), s.board()), (BoardState::Frozen(Freeze::Damage), None));
    assert_eq!(s.key(1), Some(&record(1 << 21, 2)));
    drop(s.into_parts());
    frozen_and_wiped(&w, Freeze::Damage);
}

#[test]
fn factory_with_no_identity_to_read() {
    // The identity record is the only one: damaged, nothing can be read.
    let (w, s) = provisioned_with_keys();
    drop(s.into_parts());
    let id_at = head_of(&w, fmt::IDENTITY, 0);
    w.borrow_mut().damage(id_at + 2);
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Factory);
    assert_eq!((s.identity(), s.key(1)), (None, Some(&record(1 << 21, 2))));
    all_refused(&mut s, BoardState::Factory);
    let before = w.borrow().steps;
    assert_eq!(s.wipe(&[7; 32]), Err(CommitError::State(BoardState::Factory)));
    assert_eq!(w.borrow().steps, before);
    // Written words and no complete manifest: the first provisioning, cut.
    let w = world();
    let mut s = open(&w, 2);
    w.borrow_mut().cut_at(50, Mode::Nothing);
    assert!(s.provision(&identity(1), &blob(100), &board()).is_err());
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Factory);
    all_refused(&mut s, BoardState::Factory);
    assert_eq!(s.wipe(&[7; 32]), Err(CommitError::State(BoardState::Factory)));
    assert!(w.borrow().non_blank() > 0);
}

/// An old store that is a wiped record: the wiped record alone, damaged; no identity reads.
#[test]
fn factory_from_a_damaged_wiped_record() {
    let (w, s) = provisioned_with_keys();
    let mut s = s;
    s.wipe(&[7; 32]).unwrap();
    s.idle(600_000);
    drop(s.into_parts());
    let w2 = w.borrow();
    let (heads, _, _, wiped) = fmt::read_manifest(&w2, w2.regs[1] as usize - 1).unwrap();
    assert!(heads.is_empty() && wiped != 0xFFFF);
    drop(w2);
    w.borrow_mut().damage(usize::from(wiped) + 5);
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Factory);
    let (steps, counter, regs) = { let w = w.borrow(); (w.steps, w.counter, w.regs) };
    assert_eq!(s.wipe(&[8; 32]), Err(CommitError::State(BoardState::Factory)));
    let w2 = w.borrow();
    assert_eq!((w2.steps, w2.counter, w2.regs), (steps, counter, regs), "nothing written, no bump, no erase");
}

#[test]
fn counter_fault_at_a_commit() {
    let (w, s) = provisioned_with_keys();
    let mut s = s;
    for mode in [BumpMode::Stuck, BumpMode::Jump, BumpMode::Fall] {
        w.borrow_mut().bump_mode = Some(mode);
        assert_eq!(s.commit_key(1, &record(1 << 21, 3)), Err(CommitError::State(BoardState::Frozen(Freeze::CounterFault))), "{mode:?}");
    }
}

#[test]
fn level() {
    let (w, s) = provisioned_with_keys();
    drop(s.into_parts());
    let mut s = restart(&w, 1);
    assert_eq!(s.state(), BoardState::Frozen(Freeze::Level));
    all_refused(&mut s, BoardState::Frozen(Freeze::Level));
    assert_eq!(s.wipe(&[7; 32]), Ok(()));
    assert_eq!((s.state(), s.next_admin()), (BoardState::AwaitProvisioning, Some([7; 32])));
}

/// Two readable identities with the manifest lost: the higher `seq` decides, in `identity()`, `G` and the blob.
#[test]
fn two_identities_the_higher_seq_decides() {
    let w = world();
    let mut s = restart(&w, 2);
    let blob1 = blob(10);
    s.provision(&identity(1), &blob1, &board()).unwrap();
    assert_eq!(s.identity().unwrap().generation, O, "`G` = max(0 + 1, `live`)");
    // A second identity record, complete, with a higher `seq`, where no manifest names it.
    let (at, seq) = { let w = w.borrow(); (w.regs[0] as usize & 0xFFFF, u64::from_be_bytes(w.word(w.regs[1] as usize - 1)[8..16].try_into().unwrap()) + 50) };
    let (blob2, id2) = (blob(300), Identity { rdp_level: 2, generation: 77, a_hw: 5, ..identity(2) });
    fmt::put(&mut w.borrow_mut(), at, &fmt::frame(fmt::IDENTITY, 0, &fmt::identity_body(&id2, &blob2), seq, 1));
    drop(s.into_parts());
    w.borrow_mut().lose_registers();
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Frozen(Freeze::CounterLost));
    assert_eq!(s.identity(), Some(&id2));
    let mut out = [0u8; IDENTITY_BLOB_MAX];
    assert_eq!(s.identity_blob(&mut out), Some(300));
    assert_eq!(&out[..300], &blob2[..]);
    assert_eq!(s.wipe(&[7; 32]), Ok(()));
    drop(s.into_parts());
    let w2 = w.borrow();
    let (_, _, _, wiped) = fmt::read_manifest(&w2, w2.regs[1] as usize - 1).unwrap();
    let n = fmt::header(&w2, usize::from(wiped)).unwrap().2;
    let body: Vec<u8> = (1..n + 1).flat_map(|i| w2.word(usize::from(wiped) + i)).collect();
    // `G` of the wiped record is the identity's.
    assert_eq!(u32::from_be_bytes(body[32 + K_TOMB * 87..32 + K_TOMB * 87 + 4].try_into().unwrap()), 77);
}
