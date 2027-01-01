//! `Recover` (§10.2): done, with every field of the new record; refused; the fee newer, equal or older; the commit
//! cut both ways, then a restart. At the end the epoch floor under a later fork.
mod common;

use common::*;
use solo_api::records::*;
use solo_api::seams::CommitError;
use solo_api::wire::{Act, Extension, Fee};
use solo_api::*;

const AUTH: &[u8] = b"authorized";
const OTHER: [u8; 20] = [0xEE; 20];
const FIRST: u32 = GENERAL_START;

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

fn recover(key: KeyId, s_in: u64, c_max: u64, fee: Option<Fee>) -> Act {
    Act::Recover { key, s_in, c_max, fee }
}

/// An `Extend` of key 0 to `epoch`, naming `s_in`.
fn extend(s_in: u64, epoch: u64) -> Act {
    let mut entries = [None; K_MAX];
    entries[0] = Some(Extension { s_in, epoch });
    Act::Extend { entries }
}

/// A ready board whose key 0 sleeps: no ceiling, `next_leaf` 0, and whatever the test adds to its record.
fn sleeping(edit: impl FnOnce(&mut KeyRecord)) -> Rig {
    Rig::with(1, |store| {
        store.edit_record(0, |r| {
            (r.phase, r.next_leaf) = (Phase::Cold, 0);
            edit(r);
        });
        let board = store.board().expect("a board");
        store.set_board(BoardRecord { ceilings: [0; K_MAX], ..board });
    })
}

/// The record of a sleeping copy that has whatever a record can hold: anomalies and their base, occasional leaves, an
/// entry, last messages, slot marks, no token left.
fn cluttered() -> KeyRecord {
    KeyRecord {
        phase: Phase::Cold,
        next_leaf: 0,
        marks: Marks { block_slot_next: 100, att_target_next: 0, att_source_min: 0, prefs_slot_next: 101, ptc_slot_next: 102 },
        anomalies: 2,
        anomaly_base: 1,
        last_m: [Some([9; 40]); 5],
        in_flight: Some(InFlight { e: 50, m: [8; 40], r0: Some([7; N]), stage: Stage::Open }),
        occasional: [5, 6, 7, 8],
        occasional_len: 3,
        bucket: 0,
        recovered: false,
        fee: Some(FEE),
        fee_at: 1,
    }
}

/// What `Recover` makes of `cluttered()` with `c_max` 5 and a fee at 3: active, recovered, a full bucket, nothing
/// begun, no last message, the epoch marks at 6 and 7, the slot marks as they were, the rest as it was.
fn woken() -> KeyRecord {
    let mut expected = cluttered();
    (expected.phase, expected.recovered, expected.bucket, expected.next_leaf) = (Phase::Active, true, u64::from(D) << 32, RANGE.lo);
    (expected.in_flight, expected.last_m) = (None, [None; 5]);
    (expected.marks.att_source_min, expected.marks.att_target_next) = (6, 7);
    (expected.fee, expected.fee_at) = (Some(OTHER), 3);
    expected
}

/// Done: one commit; the record as above; the tombstone with a new `s_in`, the floor and the marks; no ceiling, so
/// nothing signs until an `Extend` names the new `s_in`; then the first leaf of the range signs, from a full bucket.
#[test]
fn recover_is_done() {
    let mut rig = sleeping(|r| *r = cluttered());
    rig.admin.accept(AUTH);
    let old = rig.key_status(0).expect("key 0").s_in;
    rig.admin_act_at(&recover(0, old, 5, Some(Fee { address: OTHER, at: 3 })), 10).expect("recovered");
    assert_eq!(rig.store.record(0), Some(woken()));
    assert_eq!(rig.store.seq(), 1, "one commit");
    let board = rig.store.board().expect("a board");
    let tomb = board.tombstones.iter().flatten().find(|t| t.slot == Some(0)).expect("the tombstone");
    assert_eq!((tomb.s_in != old, tomb.next_leaf, tomb.marks, tomb.pubkey_hash), (true, RANGE.lo, woken().marks, rig.key_hash(0)));
    assert_eq!(board.ceilings[0], 0, "no ceiling");
    let status = rig.key_status(0).expect("key 0");
    assert_eq!((status.phase, status.s_in, status.ceiling, status.next_leaf, status.tokens, status.open), (Phase::Active as u8, tomb.s_in, 0, RANGE.lo, D, None));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(0, &body(&[6, 7], 1))), Refusal::AboveCeiling, "no ceiling yet");
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    rig.admin_act(&extend(tomb.s_in, 20)).expect("extended");
    let signed = rig.sign(0, &body(&[6, 7], 1));
    assert_eq!((signed.e, rig.store.record(0).expect("key 0").bucket), (FIRST, u64::from(D - 1) << 32), "the RAM started over: a full bucket");
    assert!(rig.trees[0].verifies(&signed.m, &signed.signature));
    assert_eq!(code(rig.begin(0, &body(&[5, 6], 2))), Refusal::Slashable, "the source mark is 6");
}

/// A copy with `F` anomalies past the base wakes frozen: `Recover` is done, nothing signs, and `Unfreeze` works at
/// once, without a restart.
#[test]
fn a_copy_that_wakes_frozen_can_be_unfrozen_at_once() {
    let mut rig = sleeping(|r| (r.anomalies, r.anomaly_base) = (1 + F, 1));
    rig.admin.accept(AUTH);
    let old = rig.key_status(0).expect("key 0").s_in;
    rig.admin_act_at(&recover(0, old, 5, None), 10).expect("recovered");
    let status = rig.key_status(0).expect("key 0");
    assert_eq!(status.phase, Phase::FrozenAnomaly as u8);
    rig.admin_act(&extend(status.s_in, 20)).expect("extended");
    assert_eq!(code(rig.begin(0, &body(&[6, 7], 1))), Refusal::KeyFrozen);
    rig.admin_act(&Act::Unfreeze { key: 0 }).expect("unfrozen");
    let record = rig.store.record(0).expect("key 0");
    assert_eq!((record.phase, record.anomalies, record.anomaly_base), (Phase::Active, 1 + F, 1 + F));
    assert_eq!(rig.sign(0, &body(&[6, 7], 1)).e, FIRST);
}

/// No such slot or no record: `UnknownKey`. An active key, the old `s_in` or another one, `c_max` at `u64::MAX` or
/// one below, a fee at 0 or above the order's time: `ActRefused`, nothing written. Twice: the second is refused.
#[test]
fn recover_is_refused() {
    let mut rig = Rig::with(2, |store| store.remove_key(1));
    rig.admin.accept(AUTH);
    for key in [1, 7, K_MAX as KeyId] {
        assert_eq!(code(rig.admin_act_at(&recover(key, 0, 5, None), 10)), Refusal::UnknownKey, "key {key}");
    }
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let picture = rig.store.picture();
    assert_eq!(code(rig.admin_act_at(&recover(0, S_IN, 5, None), 10)), Refusal::ActRefused, "an active key");
    assert_eq!(rig.store.picture(), picture);
    let mut rig = sleeping(|_| ());
    rig.admin.accept(AUTH);
    let old = rig.key_status(0).expect("key 0").s_in;
    let picture = (rig.store.picture(), rig.store.seq());
    for s_in in [old - 1, old + 1, 0] {
        assert_eq!(code(rig.admin_act_at(&recover(0, s_in, 5, None), 10)), Refusal::ActRefused, "s_in {s_in}");
    }
    for c_max in [u64::MAX, u64::MAX - 1] {
        assert_eq!(code(rig.admin_act_at(&recover(0, old, c_max, None), 10)), Refusal::ActRefused, "c_max {c_max}");
    }
    for at in [0, 11] {
        assert_eq!(code(rig.admin_act_at(&recover(0, old, 5, Some(Fee { address: OTHER, at })), 10)), Refusal::ActRefused, "fee at {at}");
    }
    assert_eq!((rig.store.picture(), rig.store.seq()), picture);
    // The highest `c_max` whose target fits: source `u64::MAX - 1`, target `u64::MAX`.
    rig.admin_act_at(&recover(0, old, u64::MAX - 2, None), 10).expect("recovered");
    let marks = rig.store.record(0).expect("key 0").marks;
    assert_eq!((marks.att_source_min, marks.att_target_next), (u64::MAX - 1, u64::MAX));
    // Twice: active now, under either `s_in`.
    let new = rig.key_status(0).expect("key 0").s_in;
    let picture = rig.store.picture();
    for s_in in [old, new] {
        assert_eq!(code(rig.admin_act_at(&recover(0, s_in, 5, None), 10)), Refusal::ActRefused, "twice, s_in {s_in}");
    }
    assert_eq!(rig.store.picture(), picture);
    // A `FrozenAnomaly` copy isn't a sleeping one either.
    let mut rig = sleeping(|r| r.phase = Phase::FrozenAnomaly);
    rig.admin.accept(AUTH);
    assert_eq!(code(rig.admin_act_at(&recover(0, S_IN, 5, None), 10)), Refusal::ActRefused);
}

/// The fee pair is the order's when its time is above the stored one; an equal or older one leaves the stored pair,
/// and no fee in the order does too.
#[test]
fn recover_takes_a_newer_fee_and_keeps_an_equal_or_older_one() {
    for (at, kept) in [(6, Some(OTHER)), (5, Some(FEE)), (4, Some(FEE))] {
        let mut rig = sleeping(move |r| r.fee_at = 5);
        rig.admin.accept(AUTH);
        rig.admin_act_at(&recover(0, S_IN, 5, Some(Fee { address: OTHER, at })), 10).expect("recovered");
        assert_eq!(rig.store.record(0).expect("key 0").fee, kept, "an order at {at}");
        assert_eq!(rig.store.record(0).expect("key 0").fee_at, at.max(5), "an order at {at}");
    }
    let mut rig = sleeping(|r| r.fee_at = 5);
    rig.admin.accept(AUTH);
    rig.admin_act_at(&recover(0, S_IN, 5, None), 10).expect("recovered");
    assert_eq!((rig.store.record(0).expect("key 0").fee, rig.store.record(0).expect("key 0").fee_at), (Some(FEE), 5), "no fee in the order");
}

/// The commit cut before it was written: after a restart the copy is cold as before, and the same order is taken.
/// Cut after it was written: the answer is lost, and after a restart the copy is active with every new field; the same
/// order is refused.
#[test]
fn a_recover_commit_cut_both_ways_then_a_restart() {
    for cut in [Cut::Unwritten, Cut::Written] {
        let mut rig = sleeping(|r| *r = cluttered());
        rig.admin.accept(AUTH);
        let old = rig.key_status(0).expect("key 0").s_in;
        rig.store.cut(1, CommitError::Flash, cut);
        assert_eq!(code(rig.admin_act_at(&recover(0, old, 5, None), 10)), Refusal::CommitFailed, "{cut:?}");
        let mut rig = rig.restart();
        let record = rig.store.record(0).expect("key 0");
        let status = rig.key_status(0).expect("key 0");
        match cut {
            Cut::Unwritten => {
                let cold = cluttered();
                assert_eq!((record, status.phase, status.s_in), (cold, Phase::Cold as u8, old), "cold as before");
                rig.admin_act_at(&recover(0, old, 5, None), 10).expect("the same order is taken");
                assert_eq!(rig.store.record(0), Some(KeyRecord { fee: Some(FEE), fee_at: 1, ..woken() }));
            }
            Cut::Written => {
                assert_eq!((record.phase, record.recovered, record.marks, record.in_flight, record.last_m, record.bucket), (woken().phase, true, woken().marks, None, [None; 5], u64::from(D) << 32), "active with every new field");
                assert_eq!((status.phase, status.s_in != old, status.ceiling), (Phase::Active as u8, true, 0));
                assert_eq!(code(rig.admin_act_at(&recover(0, old, 5, None), 10)), Refusal::ActRefused, "active now");
            }
        }
        assert_eq!(rig.store.seq(), 1, "{cut:?}: the cut's commit when it was written, or the order's");
    }
}

/// The floor is what keeps slot duties apart under a later fork: `Recover` to `c_max` 100, and a fork at epoch 50
/// with 64 slots per epoch. The block at slot 3300 (epoch 76) is `Slashable`; the one at the first slot of epoch 101
/// (1600 + 51 x 64 = 4864) signs. The same with the fork added before the `Recover`.
#[test]
fn the_floor_holds_under_a_later_fork_whichever_comes_first() {
    let fork = ForkEntry { epoch: 50, version: [0, 0, 0, 2], slot_ms: 12_000, slots_per_epoch: 64, pq: false };
    let add_fork = |rig: &mut Rig| rig.admin_act(&Act::AddFork { entry: fork, before: fork_hash(&[genesis()]) }).expect("added");
    let wake = |rig: &mut Rig| {
        let s_in = rig.key_status(0).expect("key 0").s_in;
        rig.admin_act_at(&recover(0, s_in, 100, None), 10).expect("recovered");
        let s_in = rig.key_status(0).expect("key 0").s_in;
        rig.admin_act(&extend(s_in, 200)).expect("extended");
    };
    for fork_first in [true, false] {
        let mut rig = sleeping(|_| ());
        rig.admin.accept(AUTH);
        if fork_first {
            add_fork(&mut rig);
        }
        wake(&mut rig);
        if !fork_first {
            add_fork(&mut rig);
        }
        let marks = rig.store.record(0).expect("key 0").marks;
        assert_eq!((marks.att_source_min, marks.att_target_next), (101, 102), "fork first {fork_first}");
        let before = (rig.store.picture(), rig.store.seq());
        assert_eq!(code(rig.begin(1, &body(&[3300], 1))), Refusal::Slashable, "slot 3300 is in epoch 76; fork first {fork_first}");
        assert_eq!((rig.store.picture(), rig.store.seq()), before);
        let signed = rig.sign(1, &body(&[4864], 1));
        assert_eq!((signed.e, rig.trees[0].verifies(&signed.m, &signed.signature)), (FIRST, true), "slot 4864 is in epoch 101; fork first {fork_first}");
    }
}
