//! Every refusal of Begin and Finish, one test each, with the neighbour that passes. A refusal writes nothing but what the
//! step's own text puts before it.
mod common;

use common::*;
use solo_api::records::*;
use solo_api::seams::{BoardState, CommitError, Freeze, Secret};
use solo_api::wire::{Begun, BEGIN, FINISH, KEY_STATUS, NONCE};
use solo_api::*;

const FIRST: u32 = GENERAL_START;
const ATT: [u64; 2] = [10, 11];

/// The refusal of an answer.
fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

/// The store must show nothing written: the picture and the commit count are as before.
fn nothing_written(before: (Picture, u64), rig: &Rig) {
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
}

#[test]
fn not_provisioned() {
    let mut rig = Rig::unprovisioned();
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::NotProvisioned);
    assert_eq!(code(rig.finish(0, FIRST, &[0; 40], 0)), Refusal::NotProvisioned);
    // The neighbour: a provisioned board answers.
    let mut rig = Rig::new(1);
    assert!(matches!(rig.begin(0, &body(&ATT, 1)), Ok(Reply::Begun(_))));
}

#[test]
fn board_frozen() {
    let mut rig = Rig::new(1);
    for state in [BoardState::Frozen(Freeze::Damage), BoardState::Factory] {
        rig.store.set_state(state);
        let before = (rig.store.picture(), rig.store.seq());
        assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::BoardFrozen);
        assert_eq!(code(rig.finish(0, FIRST, &[0; 40], 0)), Refusal::BoardFrozen);
        // KEY_STATUS works in every state.
        let status = rig.key_status(0).expect("a status");
        assert_eq!((status.board, status.tokens, status.next_leaf), (if state == BoardState::Factory { 3 } else { 2 }, D, FIRST));
        nothing_written(before, &rig);
    }
    // The neighbour: a ready board.
    rig.store.set_state(BoardState::Ready);
    assert!(matches!(rig.begin(0, &body(&ATT, 1)), Ok(Reply::Begun(_))));
}

#[test]
fn unknown_key() {
    let mut rig = Rig::new(1);
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin_key(5, 0, &body(&ATT, 1))), Refusal::UnknownKey);
    assert_eq!(code(rig.finish(200, FIRST, &[0; 40], 0)), Refusal::UnknownKey);
    assert_eq!(code(rig.key_status(5)), Refusal::UnknownKey);
    assert_eq!(code(rig.key_status(K_MAX as KeyId)), Refusal::UnknownKey);
    nothing_written(before, &rig);
    assert!(rig.key_status(0).is_ok());
}

#[test]
fn key_frozen() {
    for phase in [Phase::FrozenAnomaly, Phase::FrozenDamage] {
        let mut rig = Rig::with(1, |store| store.edit_record(0, |r| r.phase = phase));
        let before = (rig.store.picture(), rig.store.seq());
        assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::KeyFrozen, "{phase:?}");
        assert_eq!(code(rig.finish(0, FIRST, &[0; 40], 0)), Refusal::KeyFrozen, "{phase:?}");
        nothing_written(before, &rig);
    }
    // No item for the key is the same refusal.
    let mut rig = Rig::with(1, |store| store.remove_item(0));
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::KeyFrozen);
    // The neighbour: an active key with its item.
    let mut rig = Rig::new(1);
    assert!(matches!(rig.begin(0, &body(&ATT, 1)), Ok(Reply::Begun(_))));
}

#[test]
fn key_inactive() {
    for phase in [Phase::Cold, Phase::Retired] {
        let mut rig = Rig::with(1, |store| store.edit_record(0, |r| r.phase = phase));
        assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::KeyInactive, "{phase:?}");
        assert_eq!(code(rig.finish(0, FIRST, &[0; 40], 0)), Refusal::KeyInactive, "{phase:?}");
    }
    // The neighbour: an active key.
    assert!(matches!(Rig::new(1).begin(0, &body(&ATT, 1)), Ok(Reply::Begun(_))));
}

#[test]
fn no_token() {
    // An empty bucket from the start.
    let mut rig = Rig::with(1, |store| store.edit_record(0, |r| r.bucket = 0));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::NoToken);
    nothing_written(before, &rig);
    // Each `NoToken` is counted.
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::NoToken);
    // The neighbour: one whole token is enough, and not 1 ms before it.
    rig.tick.set(T0 + E_MIN / 3 - 1);
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::NoToken, "not 1 ms before");
    assert_eq!(rig.key_status(0).expect("key 0").cap_refusals, 3);
    rig.tick.set(T0 + E_MIN / 3);
    assert!(matches!(rig.begin(0, &body(&ATT, 1)), Ok(Reply::Begun(_))));
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 0);
}

#[test]
fn above_ceiling() {
    // Each key has its own: key 1's and the empty slots' say nothing about key 0.
    let ceilings = |own: u64| core::array::from_fn(|k| if k == 0 { own } else { CEILING });
    let mut rig = Rig::with(2, |store| store.set_board(BoardRecord { ceilings: ceilings(11), ..rig_board() }));
    assert_eq!((rig.key_status(0).expect("key 0").ceiling, rig.key_status(1).expect("key 1").ceiling), (11, CEILING));
    // `s_in` is found by the slot a tombstone names, not by its place in the list.
    let mut swapped = rig_board();
    (swapped.tombstones[0], swapped.tombstones[1]) = (Some(tombstone(1, 71)), Some(tombstone(0, 70)));
    let mut other = Rig::with(2, |store| store.set_board(swapped));
    assert_eq!((other.key_status(0).expect("key 0").s_in, other.key_status(1).expect("key 1").s_in), (70, 71));
    let before = (rig.store.picture(), rig.store.seq());
    // An attestation's epoch is its target.
    assert_eq!(code(rig.begin(0, &body(&[10, 12], 1))), Refusal::AboveCeiling);
    nothing_written(before, &rig);
    // The neighbour: the ceiling itself passes.
    assert!(matches!(rig.begin(0, &body(&[10, 11], 1)), Ok(Reply::Begun(_))));
    assert!(matches!(rig.begin_key(1, 0, &body(&[10, 12], 1)), Ok(Reply::Begun(_))), "key 1's own ceiling is higher");
    // 0 is none: not even epoch 0.
    let mut rig = Rig::with(1, |store| store.set_board(BoardRecord { ceilings: ceilings(0), ..rig_board() }));
    assert_eq!(code(rig.begin(0, &body(&[0, 0], 1))), Refusal::AboveCeiling);
    assert_eq!(code(rig.begin(1, &body(&[1], 1))), Refusal::AboveCeiling);
    let mut rig = Rig::with(1, |store| store.set_board(BoardRecord { ceilings: ceilings(1), ..rig_board() }));
    assert!(matches!(rig.begin(0, &body(&[0, 0], 1)), Ok(Reply::Begun(_))), "the neighbour: with a ceiling epoch 0 passes");
    // A block's epoch is its slot over 32.
    let mut rig = Rig::with(1, |store| store.set_board(BoardRecord { ceilings: ceilings(9), ..rig_board() }));
    assert_eq!(code(rig.begin(1, &body(&[320], 1))), Refusal::AboveCeiling);
    assert!(matches!(rig.begin(1, &body(&[319], 1)), Ok(Reply::Begun(_))));
}

/// The board record of a ready rig, for a test that changes one field of it.
fn rig_board() -> BoardRecord {
    Rig::new(0).store.board().expect("a board")
}

#[test]
fn wrong_reveal() {
    // The reveal is wrong when the body's last byte is 0xFF.
    let mut rig = Rig::new(1);
    let mut bad = body(&[320], 0xFF);
    bad[39] = 0xFF;
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(1, &bad)), Refusal::WrongReveal);
    nothing_written(before, &rig);
    assert_eq!(rig.events.list().iter().filter(|e| e.starts_with("open ")).collect::<Vec<_>>(), ["open Vrf"]);
    // The neighbour: any other last byte.
    assert!(matches!(rig.begin(1, &body(&[320], 0xFE)), Ok(Reply::Begun(_))));
    // Or a VRF root that isn't the key's: a sealed root of another seed.
    let mut rig = Rig::with(1, |store| store.edit_item(0, |i| i.vrf_root = [9; 40]));
    assert_eq!(code(rig.begin(1, &body(&[320], 1))), Refusal::WrongReveal);
}

#[test]
fn vault_failed() {
    // The VRF secret: before any commit.
    let mut rig = Rig::new(1);
    rig.vault.fail(Secret::Vrf);
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(1, &body(&[320], 1))), Refusal::VaultFailed);
    nothing_written(before, &rig);
    // The PRF: after commit 1, before commit 2; the entry is open without R0.
    rig.vault.fail(Secret::Prf);
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::VaultFailed);
    assert_eq!(rig.store.seq(), before.1 + 1);
    assert_eq!(rig.store.record(0).expect("key 0").in_flight.map(|f| f.r0), Some(None));
    assert_eq!(rig.events.list().iter().filter(|e| e.starts_with("open ")).collect::<Vec<_>>(), ["open Vrf", "open Prf"]);
    // The seed: after commit 3; nothing was unsealed, the entry never opens again.
    let mut rig = Rig::new(1);
    let Reply::Begun(begun) = rig.begin(0, &body(&ATT, 1)).expect("begun") else { panic!() };
    let c = rig.grind(0, begun.e, &begun.m, &begun.r0);
    rig.vault.fail(Secret::Seed);
    rig.events.clear();
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::VaultFailed);
    assert_eq!(rig.events.list().iter().filter(|e| e.starts_with("open ") || e.starts_with("lean.open")).collect::<Vec<_>>(), ["open Seed"]);
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::NoOpenEntry);
    // The neighbour: a vault that unseals.
    let mut rig = Rig::new(1);
    assert!(rig.sign(0, &body(&ATT, 1)).signature.len() == SIG_LEN);
}

#[test]
fn wrong_path() {
    let mut rig = Rig::new(1);
    let bad = body(&ATT, 1);
    // Step 6: the path doesn't lead to the root at the next leaf.
    let e = FIRST;
    let mut path = rig.trees[0].path(0);
    path[3][7] ^= 1;
    let before = (rig.store.picture(), rig.store.seq());
    let wrong = rig.begin_with(0, &bad, path);
    assert_eq!(code(wrong), Refusal::WrongPath);
    nothing_written(before, &rig);
    // Step 4: the same message as an open entry, with a path for another leaf: after commit 1 only.
    let Reply::Begun(begun) = rig.begin(0, &bad).expect("begun") else { panic!() };
    let before = (rig.store.picture(), rig.store.seq());
    let wrong = rig.begin_with(0, &bad, path);
    assert_eq!(code(wrong), Refusal::WrongPath);
    nothing_written(before, &rig);
    // The neighbour: the right path, for the same message.
    let Reply::Begun(again) = rig.begin_at(0, 0, &bad, e).expect("begun") else { panic!() };
    assert_eq!((again.e, again.r0), (begun.e, begun.r0));
}

#[test]
fn slashable() {
    let mut rig = Rig::new(1);
    rig.sign(0, &body(&ATT, 1));
    rig.sign(1, &body(&[320], 1));
    rig.sign(2, &body(&[321], 1));
    rig.sign(3, &body(&[322], 1));
    let slash = |rig: &mut Rig, kind, numbers: &[u8]| {
        let before = (rig.store.picture(), rig.store.seq());
        assert_eq!(code(rig.begin(kind, numbers)), Refusal::Slashable);
        nothing_written(before, rig);
    };
    // Attestations: the same target, a lower target, a lower source; the others: the same slot again.
    slash(&mut rig, 0, &body(&[10, 11], 2));
    slash(&mut rig, 0, &body(&[10, 10], 3));
    slash(&mut rig, 0, &body(&[9, 12], 3));
    slash(&mut rig, 1, &body(&[320], 2));
    slash(&mut rig, 2, &body(&[321], 2));
    slash(&mut rig, 3, &body(&[322], 2));
    // The neighbours: an equal source with a higher target, a higher source, a later slot.
    for att in [[10, 12], [11, 12], [11, 13]] {
        let mut rig = Rig::new(1);
        rig.sign(0, &body(&ATT, 1));
        assert!(matches!(rig.begin(0, &body(&att, 4)), Ok(Reply::Begun(_))), "{att:?}");
    }
    for kind in 1..=3 {
        let mut rig = Rig::new(1);
        rig.sign(kind, &body(&[320], 1));
        assert!(matches!(rig.begin(kind, &body(&[321], 2)), Ok(Reply::Begun(_))), "kind {kind}");
    }
}

#[test]
fn bad_request() {
    let mut rig = Rig::new(1);
    let before = (rig.store.picture(), rig.store.seq());
    // A payload its read refuses; an unknown command.
    assert_eq!(code(rig.call(BEGIN, &[0, 0])), Refusal::BadRequest);
    assert_eq!(code(rig.call(FINISH, &[0, 0, 0, 0, 0])), Refusal::BadRequest);
    assert_eq!(code(rig.call(99, &[])), Refusal::BadRequest);
    // The duties double refuses a source above the target: no mark moves.
    assert_eq!(code(rig.begin(0, &body(&[12, 11], 1))), Refusal::BadRequest);
    assert_eq!(code(rig.begin(9, &body(&ATT, 1))), Refusal::UnknownDuty);
    nothing_written(before, &rig);
    // Step 7 of Begin: a `+ 1` that would overflow; under a ceiling that lets the duty through first.
    let mut rig = Rig::with(1, |store| store.set_board(BoardRecord { ceilings: [u64::MAX; K_MAX], ..rig_board() }));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(1, &body(&[u64::MAX], 1))), Refusal::BadRequest);
    nothing_written(before, &rig);
    // The neighbour: a slot that leaves room.
    assert!(matches!(rig.begin(1, &body(&[u64::MAX - 1], 1)), Ok(Reply::Begun(_))));
    assert_eq!(rig.store.record(0).expect("key 0").marks.block_slot_next, u64::MAX);
}

#[test]
fn leaves_used_up() {
    // The next leaf outside the item's range, or `u32::MAX`: said before the path is looked at.
    let short = LeafRange { lo: GENERAL_START, hi: u64::from(GENERAL_START + 2) };
    let key = |next_leaf: u32| {
        move |store: &StoreHandle| {
            store.edit_item(0, |i| i.range = short);
            store.edit_record(0, |r| r.next_leaf = next_leaf);
        }
    };
    for next_leaf in [short.hi as u32, u32::MAX] {
        let mut rig = Rig::with(1, key(next_leaf));
        let before = (rig.store.picture(), rig.store.seq());
        assert_eq!(code(rig.begin_with(0, &body(&ATT, 1), [[0; N]; H])), Refusal::LeavesUsedUp, "{next_leaf}");
        nothing_written(before, &rig);
    }
    // `u32::MAX` alone, in a range that holds it: the next leaf after it would be 0.
    let mut rig = Rig::with(1, |store| {
        store.edit_item(0, |i| (i.b, i.range) = (32, LeafRange { lo: GENERAL_START, hi: 1 << 32 }));
        store.edit_record(0, |r| r.next_leaf = u32::MAX);
    });
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin_with(0, &body(&ATT, 1), [[0; N]; H])), Refusal::LeavesUsedUp);
    nothing_written(before, &rig);
    // The neighbour: the last leaf of the range.
    let mut rig = Rig::with(1, key(short.hi as u32 - 1));
    assert_eq!(rig.key_status(0).expect("key 0").range, short);
    let Reply::Begun(begun) = rig.begin(0, &body(&ATT, 1)).expect("begun") else { panic!() };
    assert_eq!(begun.e, short.hi as u32 - 1);
    assert_eq!(rig.store.record(0).expect("key 0").next_leaf, short.hi as u32);
}

#[test]
fn a_short_range_signs_up_to_its_last_leaf_and_starts_at_its_own_lo() {
    // `lo` above 2^20: the key starts there, signs through `hi - 1`, and is used up at the next Begin.
    let range = LeafRange { lo: GENERAL_START + 10, hi: u64::from(GENERAL_START + 12) };
    let mut rig = Rig::with(1, move |store: &StoreHandle| {
        store.edit_item(0, |i| i.range = range);
        store.edit_record(0, |r| r.next_leaf = range.lo);
    });
    assert_eq!(rig.key_status(0).expect("key 0").range, range);
    let (first, last) = (rig.sign(0, &body(&ATT, 1)), rig.sign(0, &body(&[10, 12], 2)));
    assert_eq!((first.e, last.e), (range.lo, range.hi as u32 - 1));
    assert!(rig.trees[0].verifies(&first.m, &first.signature) && rig.trees[0].verifies(&last.m, &last.signature));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(0, &body(&[10, 13], 3))), Refusal::LeavesUsedUp);
    nothing_written(before, &rig);
    let status = rig.key_status(0).expect("key 0");
    assert_eq!((status.range, status.next_leaf, status.open), (range, range.hi as u32, None));
}

#[test]
fn commit_failed() {
    // Commit 1 fails: nothing written, and nothing else.
    let mut rig = Rig::new(1);
    rig.store.cut(1, CommitError::Flash, Cut::Unwritten);
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::CommitFailed);
    nothing_written(before, &rig);
    assert_eq!(rig.events.list().iter().filter(|e| e.starts_with("commit")).count(), 0);
    // Commit 2 fails after it was written: R0 leaves nowhere, and the retry finds the entry open.
    let mut rig = Rig::new(1);
    rig.store.cut(2, CommitError::Flash, Cut::Written);
    let before = rig.store.seq();
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::CommitFailed);
    assert_eq!(rig.store.seq(), before + 2);
    // The returned record's entry is another one than the one written (commit 1).
    let mut rig = Rig::new(1);
    rig.store.mangle(1);
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::CommitFailed);
    assert_eq!(rig.store.seq(), 1);
    // ... or at commit 2.
    let mut rig = Rig::new(1);
    rig.store.cut(1, CommitError::Flash, Cut::Unwritten);
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::CommitFailed);
    rig.store.mangle(2);
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::CommitFailed);
    assert_eq!(rig.store.seq(), 2);
    assert_eq!(rig.store.record(0).expect("key 0").in_flight.map(|f| f.r0), Some(Some(rig.r0_of(0, &rig.message(0, &body(&ATT, 1)), FIRST))));
    // ... or at commit 3: the entry is committed, nothing is unsealed.
    let mut rig = Rig::new(1);
    let Reply::Begun(begun) = rig.begin(0, &body(&ATT, 1)).expect("begun") else { panic!() };
    let c = rig.grind(0, begun.e, &begun.m, &begun.r0);
    rig.store.mangle(1);
    rig.events.clear();
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::CommitFailed);
    assert_eq!(rig.events.list().iter().filter(|e| e.starts_with("open ") || e.starts_with("lean.open")).count(), 0);
    // The neighbour: a store that answers.
    let mut rig = Rig::new(1);
    assert!(rig.sign(0, &body(&ATT, 1)).signature.len() == SIG_LEN);
}

/// Begin, and the counter the host grinds: an open entry ready for Finish.
fn opened(rig: &mut Rig, body: &[u8]) -> (Begun, u32) {
    let Reply::Begun(begun) = rig.begin(0, body).expect("begun") else { panic!() };
    let c = rig.grind(0, begun.e, &begun.m, &begun.r0);
    (begun, c)
}

#[test]
fn self_check_failed() {
    // Step 9: the first randomizer doesn't compute: commit 1 landed, then the anomaly's commit; no R0.
    let mut rig = Rig::new(1);
    rig.lean.set_fault(Fault::R0None);
    let before = rig.store.seq();
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::SelfCheckFailed);
    assert_eq!(rig.store.seq(), before + 2);
    assert_eq!(rig.key_status(0).expect("key 0").anomalies, 1);
    assert_eq!(rig.store.record(0).expect("key 0").in_flight.map(|f| f.r0), Some(None));
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 33);
    // The neighbour: a leanXMSS double that computes.
    let mut rig = Rig::new(1);
    assert!(opened(&mut rig, &body(&ATT, 1)).0.r0 != [0; N]);
}

#[test]
fn wrong_message() {
    let mut rig = Rig::new(1);
    let (begun, c) = opened(&mut rig, &body(&ATT, 1));
    let before = (rig.store.picture(), rig.store.seq());
    let other = rig.message(0, &body(&[10, 12], 2));
    assert_eq!(code(rig.finish(0, begun.e, &other, c)), Refusal::WrongMessage);
    nothing_written(before, &rig);
    // No anomaly, and the entry stays open for the right message.
    assert_eq!(rig.key_status(0).expect("key 0").anomalies, 0);
    assert_eq!(rig.key_status(0).expect("key 0").open, Some(begun.e));
    // The neighbour: the message Begin stored.
    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })));
}

#[test]
fn no_open_entry() {
    let mut rig = Rig::new(1);
    let (begun, c) = opened(&mut rig, &body(&ATT, 1));
    // No entry at this leaf; and, once it is signed and cached, a counter that differs from the cached one (step 1).
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.finish(0, begun.e + 1, &begun.m, c)), Refusal::NoOpenEntry);
    nothing_written(before, &rig);
    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })));
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c + 1)), Refusal::NoOpenEntry);
    // An open entry without R0, after a cut at commit 2.
    let mut rig = Rig::new(1);
    rig.store.cut(2, CommitError::Flash, Cut::Unwritten);
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::CommitFailed);
    let m = rig.message(0, &body(&ATT, 1));
    assert_eq!(code(rig.finish(0, FIRST, &m, 0)), Refusal::NoOpenEntry);
    // The neighbour: an entry with R0.
    let mut rig = Rig::new(1);
    let (begun, c) = opened(&mut rig, &body(&ATT, 1));
    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })));
}

#[test]
fn begin_again() {
    let mut rig = Rig::new(1);
    let (begun, c) = opened(&mut rig, &body(&ATT, 1));
    let before = (rig.store.picture(), rig.store.seq());
    // After a restart the entry is open, but the path is gone.
    let mut rig = rig.restart();
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::BeginAgain);
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::BeginAgain);
    nothing_written(before, &rig);
    // The neighbour: the same Begin again, then Finish.
    let Reply::Begun(again) = rig.begin_at(0, 0, &body(&ATT, 1), begun.e).expect("begun") else { panic!() };
    assert_eq!(again, begun);
    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })));
}

#[test]
fn counter_too_big() {
    let mut rig = Rig::new(1);
    let (begun, _) = opened(&mut rig, &body(&ATT, 1));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, Q)), Refusal::CounterTooBig);
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, Q + 7)), Refusal::CounterTooBig);
    nothing_written(before, &rig);
    // The neighbour: below `Q` is checked by the digits.
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, Q - 1)), Refusal::BadCounter);
    assert_eq!(rig.key_status(0).expect("key 0").anomalies, 1);
}

#[test]
fn bad_counter() {
    let mut rig = Rig::new(1);
    let (begun, c) = opened(&mut rig, &body(&ATT, 1));
    // The least counter is a codeword's; one less isn't (unless it wrapped to 0).
    let other = if c > 0 { c - 1 } else { c + 1 };
    let before = rig.store.record(0).expect("key 0").in_flight;
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, other)), Refusal::BadCounter);
    assert_eq!(rig.key_status(0).expect("key 0").anomalies, 1);
    // The entry stays open.
    assert_eq!(rig.store.record(0).expect("key 0").in_flight, before);
    assert_eq!(rig.key_status(0).expect("key 0").open, Some(begun.e));
    assert_eq!(rig.events.count("lean.open "), 0);
    // The neighbour: the codeword's counter.
    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })));
}

#[test]
fn every_request_clocks_the_store() {
    let mut rig = Rig::new(1);
    let mut now = T0;
    for step in 0..4 {
        now += 50;
        rig.tick.set(now);
        rig.events.clear();
        match step {
            0 => {
                rig.key_status(0).expect("key 0");
            }
            1 => {
                rig.nonce().expect("a nonce");
            }
            2 => {
                assert!(matches!(rig.begin(0, &body(&ATT, 1)), Ok(Reply::Begun(_))));
            }
            _ => {
                rig.key_status(0).expect("key 0");
            }
        }
        let clocks: Vec<_> = rig.events.list().into_iter().filter(|e| e.starts_with("clock ")).collect();
        assert_eq!(clocks, [format!("clock {now}")], "request {step}");
    }
}

#[test]
fn busy() {
    // RetryLater at the first commit of a signature: Busy, no leaf opened, RAM unchanged; the next try passes.
    let mut rig = Rig::new(1);
    let status = rig.key_status(0).expect("key 0");
    rig.store.cut(1, CommitError::RetryLater, Cut::Unwritten);
    let before = (rig.store.picture(), rig.store.seq());
    rig.events.clear();
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::Busy);
    nothing_written(before, &rig);
    assert_eq!(rig.events.list().iter().filter(|e| e.starts_with("open ") || e.starts_with("lean.open")).count(), 0);
    assert_eq!(rig.key_status(0).expect("key 0"), status, "the key's RAM state is as before");
    assert!(matches!(rig.begin(0, &body(&ATT, 1)), Ok(Reply::Begun(_))));
    // At commit 3.
    let mut rig = Rig::new(1);
    let (begun, c) = opened(&mut rig, &body(&ATT, 1));
    rig.store.cut(1, CommitError::RetryLater, Cut::Unwritten);
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::Busy);
    nothing_written(before, &rig);
    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })));
}

#[test]
fn begin_while_paced_or_starved_is_busy_before_prf() {
    // An entry with r0: None, the store paced: 100 Begins, no PRF, all Busy; after the wait Begin works.
    let mut rig = Rig::new(1);
    let body = body(&ATT, 1);
    rig.store.cut(2, CommitError::Flash, Cut::Unwritten);
    assert_eq!(code(rig.begin(0, &body)), Refusal::CommitFailed);
    let entry = rig.store.record(0).expect("key 0").in_flight.expect("an open entry");
    assert_eq!(entry.r0, None);
    let e = entry.e;
    let mut rig = rig.restart();
    rig.store.set_pacing(1, 2000);
    let tokens = rig.key_status(0).expect("key 0").tokens;
    rig.events.clear();
    for _ in 0..100 {
        assert_eq!(code(rig.begin_at(0, 0, &body, e)), Refusal::Busy);
    }
    assert_eq!(rig.events.count("open Prf"), 0);
    assert_eq!(rig.key_status(0).expect("key 0").tokens, tokens, "no token");
    // The same with no wait on, but no segment left for the commit.
    rig.store.set_pacing(1, 0);
    rig.store.set_starved(true);
    for _ in 0..100 {
        assert_eq!(code(rig.begin_at(0, 0, &body, e)), Refusal::Busy);
    }
    assert_eq!(rig.events.count("open Prf"), 0);
    assert_eq!(rig.key_status(0).expect("key 0").tokens, tokens, "no token");
    rig.store.set_starved(false);
    assert!(matches!(rig.begin_at(0, 0, &body, e), Ok(Reply::Begun(_))));
}

#[test]
fn counter_worn() {
    let mut rig = Rig::new(1);
    rig.store.cut(1, CommitError::CounterWorn, Cut::Unwritten);
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::CounterWorn);
    nothing_written(before, &rig);
    assert!(matches!(rig.begin(0, &body(&ATT, 1)), Ok(Reply::Begun(_))));
}

#[test]
fn the_same_message_again_in_and_out_of_the_cache() {
    let mut rig = Rig::new(1);
    let first = rig.sign(0, &body(&ATT, 1));
    // While it is the last released signature: the same bytes, no write.
    let before = (rig.store.picture(), rig.store.seq());
    let Reply::Signed { signature, reveal } = rig.begin(0, &body(&ATT, 1)).expect("from the cache") else { panic!() };
    assert_eq!((signature, reveal, (rig.store.picture(), rig.store.seq())), (first.signature, None, before));
    // A signature of another kind replaces the cache: the same message gets a new leaf, at the duty rules' price.
    rig.sign(1, &body(&[320], 1));
    let Reply::Begun(again) = rig.begin(0, &body(&ATT, 1)).expect("a new leaf") else { panic!() };
    assert_eq!(again.e, first.e + 2);
    assert_ne!(again.r0, first.r0);
    assert_eq!(rig.store.record(0).expect("key 0").next_leaf, first.e + 3);
    // After a later message of its own kind, the old one is slashable, cache or no cache.
    rig.sign(0, &body(&[10, 12], 2));
    assert_eq!(code(rig.begin(0, &body(&[10, 11], 3))), Refusal::Slashable);
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::Slashable);
}

#[test]
fn begin_again_after_a_restart_for_a_block() {
    let mut rig = Rig::new(1);
    let (begun, c) = rig.open_as(1, &body(&[320], 1));
    let mut rig = rig.restart();
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::BeginAgain);
    // The same Begin brings the path and the reveal back: the same R0, and the reply carries the same reveal.
    let Reply::Begun(again) = rig.begin_at(0, 1, &body(&[320], 1), begun.e).expect("begun") else { panic!() };
    assert_eq!(again, begun);
    let Reply::Signed { signature, reveal } = rig.finish(0, begun.e, &begun.m, c).expect("signed") else { panic!() };
    assert_eq!(reveal, Some(rig.reveal(0, 320)));
    assert!(rig.trees[0].verifies(&begun.m, &signature));
    // §7.5: a repeated Finish and a repeated Begin give the reveal with the cached signature.
    let Reply::Signed { signature: again, reveal: again_reveal } = rig.finish(0, begun.e, &begun.m, c).expect("cached Finish") else { panic!() };
    assert_eq!((again, again_reveal), (signature, reveal));
    let Reply::Signed { signature: cached, reveal: cached_reveal } = rig.begin(1, &body(&[320], 1)).expect("cached Begin") else { panic!() };
    assert_eq!((cached, cached_reveal), (signature, reveal));
    // After a restart the same Begin gives the same M; another block is a new message for a used slot.
    let mut rig = rig.restart();
    let again = rig.sign(1, &body(&[320], 1));
    assert_eq!(again.m, begun.m);
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(1, &body(&[320], 2))), Refusal::Slashable);
    nothing_written(before, &rig);
}

/// Another block for the same slot leaves the open entry open; the first request can still finish.
#[test]
fn another_block_at_the_same_slot_leaves_the_open_entry() {
    let mut rig = Rig::new(1);
    let (begun, c) = rig.open_as(1, &body(&[320], 1));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(1, &body(&[320], 2))), Refusal::Slashable);
    nothing_written(before, &rig);
    assert_eq!(rig.key_status(0).expect("key 0").open, Some(begun.e));
    let Reply::Signed { signature, reveal } = rig.finish(0, begun.e, &begun.m, c).expect("signed") else { panic!() };
    assert_eq!(reveal, Some(rig.reveal(0, 320)));
    assert!(rig.trees[0].verifies(&begun.m, &signature));
}

#[test]
fn before_the_fork() {
    let first = ForkEntry { epoch: 0, version: [0, 0, 0, 1], slot_ms: 12_000, slots_per_epoch: 32, pq: false };
    let mut entries = [None; MAX_FORKS];
    entries[..2].copy_from_slice(&[Some(first), Some(ForkEntry { epoch: ATT[1] + 1, version: [0, 0, 0, 2], pq: true, ..first })]);
    let mut rig = Rig::with(1, |store| store.set_board(BoardRecord { tombstones: [None; K_TOMB], schedule: Schedule { entries }, ceilings: [CEILING; K_MAX] }));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(0, &body(&ATT, 1))), Refusal::BeforeFork);
    nothing_written(before, &rig);
    // The neighbour: the fork's own first epoch.
    assert!(matches!(rig.begin(0, &body(&[ATT[0], ATT[1] + 1], 1)), Ok(Reply::Begun(_))));
}

#[test]
fn malformed_status_and_nonce_requests() {
    let mut rig = Rig::new(1);
    for payload in [&[][..], &[0, 0]] {
        assert_eq!(code(rig.call(KEY_STATUS, payload)), Refusal::BadRequest);
    }
    assert_eq!(code(rig.call(NONCE, &[0])), Refusal::BadRequest);
}
