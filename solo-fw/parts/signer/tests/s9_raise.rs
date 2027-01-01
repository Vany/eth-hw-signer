//! `Raise` (§10.1): the epoch marks rise, never fall, above the ceiling if need be; and the same commit ends
//! whatever was begun, whether or not a mark moved, taking the pending anomalies along as `SetFee` does.
mod common;

use common::*;
use solo_api::records::*;
use solo_api::seams::CommitError;
use solo_api::wire::{Act, Begun};
use solo_api::*;

const AUTH: &[u8] = b"authorized";
const FIRST: u32 = GENERAL_START;

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

fn raise(s_in: u64, epoch: u64) -> Act {
    Act::Raise { key: 0, s_in, epoch }
}

/// Epoch marks of a key whose last vote was `(source, target)`, slot marks 0.
fn marks(source: u64, target: u64) -> Marks {
    Marks { att_source_min: source, att_target_next: target, ..Marks::default() }
}

/// What the record holds for one entry: its stage, and the last messages.
fn entry(rig: &Rig) -> (Option<Stage>, [Option<Message>; 5]) {
    let record = rig.store.record(0).expect("key 0");
    (record.in_flight.map(|f| f.stage), record.last_m)
}

/// One commit, no token: to 5 on fresh marks gives source 5, target 6 and slot marks 0; below the present marks
/// nothing moves; above the ceiling the marks go there all the same; the highest epoch fits; the phase stays, a
/// sleeping copy's too.
#[test]
fn raise_lifts_the_epoch_marks_and_never_lowers_them() {
    for phase in [Phase::Active, Phase::Cold, Phase::FrozenAnomaly] {
        let mut rig = Rig::with(1, |store| store.edit_record(0, |r| r.phase = phase));
        rig.admin.accept(AUTH);
        let seq = rig.store.seq();
        rig.admin_act(&raise(S_IN, 5)).expect("raised");
        let record = rig.store.record(0).expect("key 0");
        assert_eq!(record.marks, marks(5, 6), "{phase:?}");
        assert_eq!((record.phase, record.next_leaf, record.bucket), (phase, RANGE.lo, u64::from(D) << 32), "{phase:?}: the phase, the leaf and the token stay");
        assert_eq!((rig.store.seq(), rig.store.board().expect("a board").ceilings[0]), (seq + 1, CEILING), "{phase:?}: one commit, the ceiling stays");
        // Below the present marks: unchanged, one commit all the same.
        rig.admin_act(&raise(S_IN, 3)).expect("raised");
        assert_eq!(rig.store.record(0).expect("key 0").marks, marks(5, 6), "{phase:?}");
        assert_eq!(rig.store.seq(), seq + 2, "{phase:?}");
        // Above the ceiling.
        let mut rig = Rig::with(1, |store| {
            let mut ceilings = [CEILING; K_MAX];
            ceilings[0] = 9;
            let board = store.board().expect("a board");
            store.set_board(BoardRecord { ceilings, ..board });
        });
        rig.admin.accept(AUTH);
        rig.admin_act(&raise(S_IN, 20)).expect("raised");
        assert_eq!(rig.key_status(0).expect("key 0").ceiling, 9);
        assert_eq!(rig.store.record(0).expect("key 0").marks, marks(20, 21));
        // The highest epoch: source `u64::MAX - 1`, target `u64::MAX`.
        rig.admin_act(&raise(S_IN, u64::MAX - 1)).expect("raised");
        assert_eq!(rig.store.record(0).expect("key 0").marks, marks(u64::MAX - 1, u64::MAX));
    }
    // Each mark on its own: the source rises and the target is above it already; then the target rises.
    let slot_marks = Marks { block_slot_next: 300, prefs_slot_next: 301, ptc_slot_next: 302, ..marks(7, 8) };
    let mut rig = Rig::with(1, |store| store.edit_record(0, |r| r.marks = slot_marks));
    rig.admin.accept(AUTH);
    rig.admin_act(&raise(S_IN, 5)).expect("raised");
    assert_eq!(rig.store.record(0).expect("key 0").marks, slot_marks, "nothing above a source of 5 and a target of 8");
    rig.admin_act(&raise(S_IN, 9)).expect("raised");
    assert_eq!(rig.store.record(0).expect("key 0").marks, Marks { att_source_min: 9, att_target_next: 10, ..slot_marks }, "the slot marks stay");
}

/// No such slot or record: `UnknownKey`. `Retired`, `FrozenDamage`, another `s_in`, and `epoch + 1` not fitting:
/// `ActRefused`, nothing written, and nothing ended: an open entry finishes after a refused order.
#[test]
fn raise_is_refused() {
    let mut rig = Rig::with(2, |store| store.remove_key(1));
    rig.admin.accept(AUTH);
    for key in [1, 7, K_MAX as KeyId] {
        assert_eq!(code(rig.admin_act(&Act::Raise { key, s_in: 0, epoch: 5 })), Refusal::UnknownKey, "key {key}");
    }
    let mut rig = Rig::with(2, |store| store.edit_record(1, |r| r.phase = Phase::Retired));
    rig.admin.accept(AUTH);
    assert_eq!(code(rig.admin_act(&Act::Raise { key: 1, s_in: S_IN + 1, epoch: 5 })), Refusal::ActRefused, "retired");
    let mut rig = Rig::with(2, |store| store.edit_record(1, |r| r.phase = Phase::FrozenDamage));
    rig.admin.accept(AUTH);
    assert_eq!(code(rig.admin_act(&Act::Raise { key: 1, s_in: S_IN + 1, epoch: 5 })), Refusal::ActRefused, "damaged");
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let (begun, c) = rig.open(&body(&[10, 20], 1));
    let picture = (rig.store.picture(), rig.store.seq());
    for s_in in [S_IN - 1, S_IN + 1, 0] {
        assert_eq!(code(rig.admin_act(&raise(s_in, 20))), Refusal::ActRefused, "s_in {s_in}");
    }
    assert_eq!(code(rig.admin_act(&raise(S_IN, u64::MAX))), Refusal::ActRefused, "epoch + 1 doesn't fit");
    assert_eq!((rig.store.picture(), rig.store.seq()), picture, "nothing written");
    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })), "the refused orders ended nothing");
}

/// An attestation begun, then `Raise` past its target: the entry is `Used`, the last messages are gone, `Finish` gives
/// `NoOpenEntry`, also after a restart, and the same `BEGIN` again is `Slashable`. The next attestation gets the next
/// leaf: the entry's is lost.
#[test]
fn raise_ends_an_open_entry() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let duty = body(&[10, 20], 1);
    let (begun, c) = rig.open(&duty);
    assert_eq!(rig.key_status(0).expect("key 0").marks, marks(10, 21));
    rig.admin_act(&raise(S_IN, 20)).expect("raised past the target");
    let record = rig.store.record(0).expect("key 0");
    assert_eq!(record.in_flight, Some(InFlight { e: begun.e, m: begun.m, r0: Some(begun.r0), stage: Stage::Used }), "the entry as it was, used");
    assert_eq!((record.last_m, record.marks, record.next_leaf), ([None; 5], marks(20, 21), begun.e + 1));
    assert_eq!(rig.key_status(0).expect("key 0").open, None);
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::NoOpenEntry);
    assert_eq!(code(rig.begin_at(0, 0, &duty, begun.e)), Refusal::Slashable, "the same BEGIN again");
    let mut rig = rig.restart();
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::NoOpenEntry, "after a restart");
    assert_eq!(code(rig.begin_at(0, 0, &duty, begun.e)), Refusal::Slashable, "after a restart");
    let signed = rig.sign(0, &body(&[21, 22], 1));
    assert_eq!((signed.e, rig.trees[0].verifies(&signed.m, &signed.signature)), (begun.e + 1, true));
}

/// An attestation signed, then `Raise` past its target: `Finish` for the signature just released (same leaf, `M` and
/// counter) gives `NoOpenEntry`, not the cached one; the same `BEGIN` again is `Slashable`, not the cache either.
#[test]
fn raise_ends_a_released_signature() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let duty = body(&[10, 20], 1);
    let signed = rig.sign(0, &duty);
    rig.admin_act(&raise(S_IN, 20)).expect("raised past the target");
    assert_eq!(entry(&rig), (Some(Stage::Used), [None; 5]));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.finish(0, signed.e, &signed.m, signed.c)), Refusal::NoOpenEntry, "not the cached signature");
    assert_eq!(code(rig.begin(0, &duty)), Refusal::Slashable, "not from the cache either");
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
}

/// The raise's commit written and its answer lost: `CommitFailed`, and the entry is used all the same, an open one or
/// a released one: `NoOpenEntry`, `Slashable` on the live signer, then again after a restart. Cut before it was
/// written: nothing ended, as if no order had come; `Finish` asks for the same `BEGIN` once, whose path `raise`
/// dropped from RAM before the commit.
#[test]
fn a_raise_commit_cut_both_ways() {
    for cut in [Cut::Written, Cut::Unwritten] {
        for open in [true, false] {
            let mut rig = Rig::new(1);
            rig.admin.accept(AUTH);
            let duty = body(&[10, 20], 1);
            let (begun, c) = if open {
                rig.open(&duty)
            } else {
                let Signed { e, r0, m, c, .. } = rig.sign(0, &duty);
                (Begun { e, r0, m }, c)
            };
            rig.store.cut(1, CommitError::Flash, cut);
            assert_eq!(code(rig.admin_act(&raise(S_IN, 20))), Refusal::CommitFailed, "{cut:?}, open {open}");
            if cut == Cut::Written {
                assert_eq!(entry(&rig), (Some(Stage::Used), [None; 5]), "{cut:?}, open {open}");
                assert_eq!(rig.store.record(0).expect("key 0").marks, marks(20, 21));
                assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::NoOpenEntry, "{cut:?}, open {open}: live");
                assert_eq!(code(rig.begin_at(0, 0, &duty, begun.e)), Refusal::Slashable, "{cut:?}, open {open}: live");
                let mut rig = rig.restart();
                assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::NoOpenEntry, "{cut:?}, open {open}: after a restart");
                assert_eq!(code(rig.begin_at(0, 0, &duty, begun.e)), Refusal::Slashable, "{cut:?}, open {open}: after a restart");
            } else {
                assert_eq!(rig.store.record(0).expect("key 0").marks, marks(10, 21), "{cut:?}: no raise was written");
                if open {
                    assert_eq!(entry(&rig).0, Some(Stage::Open), "{cut:?}: the entry is as it was");
                    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::BeginAgain, "{cut:?}: the RAM's path went before the commit");
                    let Reply::Begun(again) = rig.begin_at(0, 0, &duty, begun.e).expect("the same BEGIN brings it back") else { panic!("not begun") };
                    assert_eq!(again, begun);
                    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })), "{cut:?}: it signs");
                } else {
                    // The cache went with the context before the commit: the same message again is the exception's, at a new leaf.
                    let Reply::Begun(again) = rig.begin(0, &duty).expect("the same message again") else { panic!("not begun") };
                    assert_eq!(again.e, begun.e + 1);
                    let c = rig.grind(0, again.e, &again.m, &again.r0);
                    assert!(matches!(rig.finish(0, again.e, &again.m, c), Ok(Reply::Signed { .. })));
                }
            }
        }
    }
}

/// A duty of each kind, the slot duties in epoch 30: an attestation (8, 20), a block, a preference and a payload
/// attestation at slots 960, 961 and 962.
fn duties() -> [(u8, Vec<u8>); 4] {
    [(0, body(&[8, 20], 1)), (1, body(&[960], 1)), (2, body(&[961], 1)), (3, body(&[962], 1))]
}

/// "Signed, then raised past it, the same `BEGIN`" for all four duties: `Slashable` each. Without the raise the same
/// duty again passes, by the same-message exception. For the slot duties, whose epoch 30 is above the raise, their own
/// marks refuse: that shows `last_m` is gone.
#[test]
fn the_same_duty_again_after_a_raise_is_slashable_for_every_kind() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    for (kind, duty) in duties() {
        let signed = rig.sign(kind, &duty);
        assert_eq!(signed.e, FIRST + usize::from(kind) as u32);
    }
    for (kind, duty) in duties() {
        assert!(rig.begin(kind, &duty).is_ok(), "kind {kind}: without a raise the same duty again passes");
    }
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    for (kind, duty) in duties() {
        rig.sign(kind, &duty);
    }
    rig.admin_act(&raise(S_IN, 20)).expect("raised past the attestation");
    assert_eq!(entry(&rig), (Some(Stage::Used), [None; 5]));
    let before = (rig.store.picture(), rig.store.seq());
    for (kind, duty) in duties() {
        assert_eq!(code(rig.begin(kind, &duty)), Refusal::Slashable, "kind {kind}: after the raise");
        assert_eq!((rig.store.picture(), rig.store.seq()), before, "kind {kind}");
    }
    // Their own marks: the raise's source is 20, the slot duties' epoch 30.
    let after = rig.store.record(0).expect("key 0").marks;
    assert_eq!(after, Marks { block_slot_next: 961, prefs_slot_next: 962, ptc_slot_next: 963, ..marks(20, 21) });
}

/// An open target 9, then `Raise` to 3: no mark moves, and the entry is `Used` all the same; `Finish` gives
/// `NoOpenEntry`.
#[test]
fn a_raise_that_moves_no_mark_ends_what_was_begun() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let (begun, c) = rig.open(&body(&[8, 9], 1));
    let before = rig.store.record(0).expect("key 0").marks;
    assert_eq!(before, marks(8, 10));
    rig.admin_act(&raise(S_IN, 3)).expect("raised");
    let record = rig.store.record(0).expect("key 0");
    assert_eq!((record.marks, record.in_flight.map(|f| f.stage), record.last_m), (before, Some(Stage::Used), [None; 5]));
    assert_eq!(rig.store.seq(), 3, "Begin's two commits and the raise's one");
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::NoOpenEntry);
}

/// A pending anomaly isn't lost: the raise's commit counts it, at no token. With the one that reaches `F` pending:
/// the key is `FrozenAnomaly`, the marks are raised, nothing is pending.
#[test]
fn raise_takes_the_pending_anomalies_along() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    rig.spend(D - 1);
    let (begun, c) = rig.open(&body(&[10, 2000], 1));
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 0);
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::BadCounter);
    assert_eq!(rig.store.record(0).expect("key 0").anomalies, 0, "pending, not written");
    rig.admin_act(&raise(S_IN, 5)).expect("raised");
    let record = rig.store.record(0).expect("key 0");
    assert_eq!((record.anomalies, record.phase, record.marks, record.in_flight.map(|f| f.stage)), (1, Phase::Active, marks(10, 2001), Some(Stage::Used)));
    let status = rig.key_status(0).expect("key 0");
    assert_eq!((status.anomalies, status.tokens), (1, 0), "written once, nothing pending, no token");
    // Three written, the fourth pending: the raise counts it, and the key freezes.
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    rig.spend(D - 2 * (F - 1) - 1);
    for k in 0..F - 1 {
        let (begun, c) = rig.open(&body(&[10, 2000 + u64::from(k)], 1));
        assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::BadCounter);
    }
    let (begun, c) = rig.open(&body(&[10, 2000 + u64::from(F - 1)], 1));
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::BadCounter);
    assert_eq!(rig.key_status(0).expect("key 0").phase, Phase::Active as u8);
    rig.admin_act(&raise(S_IN, 3000)).expect("raised above every mark");
    let record = rig.store.record(0).expect("key 0");
    assert_eq!((record.anomalies, record.anomaly_base, record.phase, record.marks), (F, 0, Phase::FrozenAnomaly, marks(3000, 3001)));
    assert_eq!(rig.key_status(0).expect("key 0").anomalies, F, "nothing pending");
    assert_eq!(code(rig.begin(0, &body(&[2001], 1))), Refusal::KeyFrozen);
}
