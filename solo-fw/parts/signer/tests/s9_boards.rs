//! Two boards, one tree: the first holds the key active over leaves 2^20 to 2^20 + 16, the second a sleeping
//! copy over 2^20 + 17 to 2^20 + 33. The copy wakes by `Recover` (§10.2), and the epoch marks keep what the two
//! sign apart (§7.1).
mod common;

use common::*;
use solo_api::records::*;
use solo_api::wire::{Act, Extension};
use solo_api::*;

const AUTH: &[u8] = b"authorized";
const SPE: u64 = 32;
const _: () = assert!(SLOTS_PER_EPOCH == 32);

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

/// `GENERAL_START` as a `u64`, for the ranges' ends.
const LO: u64 = 1 << 20;
const _: () = assert!(GENERAL_START == 1 << 20);
/// Board A's copy: leaves 2^20 to 2^20 + 16, active.
const A: LeafRange = LeafRange { lo: GENERAL_START, hi: LO + 17 };
/// Board B's copy: leaves 2^20 + 17 to 2^20 + 33, asleep.
const B: LeafRange = LeafRange { lo: GENERAL_START + 17, hi: LO + 34 };

fn att(source: u64, target: u64) -> Vec<u8> {
    body(&[source, target], 1)
}

fn extend(s_in: u64, epoch: u64) -> Act {
    let mut entries = [None; K_MAX];
    entries[0] = Some(Extension { s_in, epoch });
    Act::Extend { entries }
}

/// A board holding the key over `range`: active with `ceiling`, or asleep with none.
fn board(range: LeafRange, cold: bool, ceiling: u64) -> Rig {
    Rig::with(1, move |store| {
        store.edit_item(0, |i| i.range = range);
        store.edit_record(0, |r| (r.phase, r.next_leaf) = if cold { (Phase::Cold, 0) } else { (Phase::Active, range.lo) });
        let board = store.board().expect("a board");
        store.set_board(BoardRecord { ceilings: [ceiling; K_MAX], ..board });
    })
}

/// A signs targets 1 to 5 under ceiling 5. B answers `KeyInactive` to each of those duties; `Recover` with `c_max` 5
/// leaves it without a ceiling; an `Extend` naming the old `s_in` is refused, the new one to 20 is taken; then source
/// 5 and target 6 are `Slashable`, (6, 7) signs at B's `lo`, the last slot of epoch 5 is `Slashable` for every slot
/// duty and the first of epoch 6 signs. A can't sign target 6. No leaf is signed on both.
#[test]
fn a_sleeping_copy_wakes_and_no_leaf_is_signed_on_both_boards() {
    let mut a = board(A, false, 5);
    let mut leaves_a = Vec::new();
    for target in 1..=5 {
        let signed = a.sign(0, &att(0, target));
        assert!(a.trees[0].verifies(&signed.m, &signed.signature) && A.holds(signed.e), "target {target}");
        leaves_a.push(signed.e);
    }
    assert_eq!(leaves_a, (A.lo..A.lo + 5).collect::<Vec<_>>());
    assert_eq!(a.key_status(0).expect("key 0").marks, Marks { att_target_next: 6, ..Marks::default() });

    let mut b = board(B, true, 0);
    b.admin.accept(AUTH);
    assert_eq!(b.key_status(0).expect("key 0").next_leaf, 0, "where the tree has no leaf");
    for target in 1..=5 {
        assert_eq!(code(b.begin_at(0, 0, &att(0, target), B.lo)), Refusal::KeyInactive, "target {target}, with the path of the range's lo");
    }
    let old = b.key_status(0).expect("key 0").s_in;
    b.admin_act(&Act::Recover { key: 0, s_in: old, c_max: 5, fee: None }).expect("recovered");
    let status = b.key_status(0).expect("key 0");
    assert_eq!((status.phase, status.s_in != old, status.ceiling, status.next_leaf, status.marks), (Phase::Active as u8, true, 0, B.lo, Marks { att_source_min: 6, att_target_next: 7, ..Marks::default() }));
    assert_eq!(code(b.begin_at(0, 0, &att(6, 7), B.lo)), Refusal::AboveCeiling, "no ceiling: still nothing signs");
    let before = (b.store.picture(), b.store.seq());
    assert_eq!(code(b.admin_act(&extend(old, 20))), Refusal::ActRefused, "the old s_in");
    assert_eq!((b.store.picture(), b.store.seq()), before);
    b.admin_act(&extend(status.s_in, 20)).expect("extended");

    let before = (b.store.picture(), b.store.seq());
    for duty in [att(5, 7), att(6, 6)] {
        assert_eq!(code(b.begin(0, &duty)), Refusal::Slashable, "{duty:?}");
        assert_eq!((b.store.picture(), b.store.seq()), before);
    }
    let first = b.sign(0, &att(6, 7));
    assert!(b.trees[0].verifies(&first.m, &first.signature));
    let mut leaves_b = vec![first.e];
    for kind in 1..=3 {
        let before = (b.store.picture(), b.store.seq());
        assert_eq!(code(b.begin(kind, &body(&[5 * SPE + 31], 1))), Refusal::Slashable, "kind {kind}: the last slot of epoch 5");
        assert_eq!((b.store.picture(), b.store.seq()), before, "kind {kind}");
        let signed = b.sign(kind, &body(&[6 * SPE], 1));
        assert!(b.trees[0].verifies(&signed.m, &signed.signature), "kind {kind}: the first slot of epoch 6");
        leaves_b.push(signed.e);
    }
    assert_eq!(leaves_b, (B.lo..B.lo + 4).collect::<Vec<_>>(), "at B's leaves, from its lo");

    let before = (a.store.picture(), a.store.seq());
    assert_eq!(code(a.begin(0, &att(5, 6))), Refusal::AboveCeiling, "A's ceiling is 5: target 6 is above it");
    assert_eq!((a.store.picture(), a.store.seq()), before);
    assert!(leaves_a.iter().all(|e| !leaves_b.contains(e)), "no leaf signed on both");
    assert!(leaves_a.iter().all(|e| A.holds(*e)) && leaves_b.iter().all(|e| B.holds(*e)));
}
