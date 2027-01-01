//! The payload envelope of the block signed last (§7.1).
mod common;

use common::*;
use solo_api::records::*;
use solo_api::seams::DutyKind;
use solo_api::wire::{Act, Extension, Fee};
use solo_api::*;

const FIRST: u32 = GENERAL_START;
const AUTH: &[u8] = b"authorized";
const OTHER: [u8; 20] = [0xEE; 20];

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

fn nothing_written(before: (Picture, u64), rig: &Rig) {
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
}

fn block(slot: u64, tag: u8) -> Vec<u8> {
    body(&[slot], tag)
}

fn env(slot: u64, tag: u8, extra: u8) -> Vec<u8> {
    envelope_body(slot, tag, extra, false)
}

/// Block then envelope: signed, `last_m` as the table, marks unchanged, one leaf each.
#[test]
fn a_block_then_its_envelope_signs() {
    let mut rig = Rig::new(1);
    let b = rig.sign(DutyKind::Block as u8, &block(320, 1));
    let marks = rig.store.record(0).expect("key 0").marks;
    let e = rig.sign(DutyKind::PayloadEnvelope as u8, &env(320, 1, 1));
    assert_eq!((b.e, e.e), (FIRST, FIRST + 1));
    assert!(rig.trees[0].verifies(&e.m, &e.signature));
    let record = rig.store.record(0).expect("key 0");
    assert_eq!(record.last_m[DutyKind::Block as usize], Some(b.m));
    assert_eq!(record.last_m[DutyKind::PayloadEnvelope as usize], Some(e.m));
    assert_eq!(record.marks, marks, "the envelope leaves the marks alone");
}

/// Refused with nothing written: no block yet; another block's header; the block before last; another envelope
/// after a finished one and after a begun unfinished one; a wrong address and none set; after raise; after
/// Recover; above the ceiling.
#[test]
fn an_envelope_the_rule_refuses_writes_nothing() {
    let mut rig = Rig::new(1);
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(4, &env(320, 1, 1))), Refusal::WrongBlock, "no block yet");
    nothing_written(before, &rig);

    rig.sign(1, &block(320, 1));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(4, &env(320, 2, 1))), Refusal::WrongBlock, "another block");
    nothing_written(before, &rig);

    rig.sign(1, &block(321, 2));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(4, &env(320, 1, 1))), Refusal::WrongBlock, "the block before last");
    nothing_written(before, &rig);

    rig.sign(4, &env(321, 2, 1));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(4, &env(321, 2, 2))), Refusal::WrongBlock, "another envelope after a finished one");
    nothing_written(before, &rig);

    rig.sign(1, &block(322, 3));
    let Reply::Begun(_) = rig.begin(4, &env(322, 3, 1)).expect("begun") else { panic!("not begun") };
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(4, &env(322, 3, 2))), Refusal::WrongBlock, "another envelope after a begun unfinished one");
    nothing_written(before, &rig);

    let mut rig = Rig::new(1);
    rig.sign(1, &block(320, 1));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(4, &envelope_body(320, 1, 1, true))), Refusal::WrongFee, "wrong address");
    nothing_written(before, &rig);

    let mut rig = Rig::with(1, |store| store.edit_record(0, |r| r.fee = None));
    rig.sign(1, &block(320, 1));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(4, &env(320, 1, 1))), Refusal::WrongFee, "none set");
    nothing_written(before, &rig);
}

/// After a raise, after a Recover, and above the ceiling: refused, nothing written.
#[test]
fn an_envelope_after_raise_recover_or_above_the_ceiling_is_refused() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    rig.sign(1, &block(320, 1));
    rig.sign(4, &env(320, 1, 1));
    rig.admin_act(&Act::Raise { key: 0, s_in: S_IN, epoch: 20 }).expect("raised");
    assert_eq!(rig.store.record(0).expect("key 0").last_m, [None; 5]);
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(4, &env(320, 1, 1))), Refusal::WrongBlock, "after a raise");
    nothing_written(before, &rig);

    // A cold record that holds the `M` of block (320, 1) from another rig with the same key, and an empty
    // envelope entry: only Recover's clearing of `last_m` then refuses the envelope.
    let mut other = Rig::new(1);
    let held = other.sign(1, &block(320, 1)).m;
    let mut rig = Rig::with(1, |store| {
        store.edit_record(0, |r| {
            (r.phase, r.next_leaf) = (Phase::Cold, 0);
            r.last_m[DutyKind::Block as usize] = Some(held);
            r.last_m[DutyKind::PayloadEnvelope as usize] = None;
        });
        let board = store.board().expect("a board");
        store.set_board(BoardRecord { ceilings: [0; K_MAX], ..board });
    });
    rig.admin.accept(AUTH);
    let s_in = rig.key_status(0).expect("key 0").s_in;
    rig.admin_act_at(&Act::Recover { key: 0, s_in, c_max: 5, fee: Some(Fee { address: FEE, at: 3 }) }, 10).expect("recovered");
    let s_in = rig.key_status(0).expect("key 0").s_in;
    let mut entries = [None; K_MAX];
    entries[0] = Some(Extension { s_in, epoch: 20 });
    rig.admin_act(&Act::Extend { entries }).expect("extended");
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(4, &env(320, 1, 1))), Refusal::WrongBlock, "after Recover");
    nothing_written(before, &rig);

    let mut rig = Rig::new(1);
    rig.sign(1, &block(320, 1));
    // Slot of epoch CEILING+1: 32 slots per epoch.
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(4, &env((CEILING + 1) * 32, 1, 1))), Refusal::AboveCeiling);
    nothing_written(before, &rig);
}

/// The same envelope again: from the cache; after a restart at a new leaf.
#[test]
fn the_same_envelope_again_is_the_cache_or_a_new_leaf() {
    let mut rig = Rig::new(1);
    rig.sign(1, &block(320, 1));
    let first = rig.sign(4, &env(320, 1, 1));
    let Reply::Signed { signature, .. } = rig.begin(4, &env(320, 1, 1)).expect("from the cache") else { panic!("not signed") };
    assert_eq!(signature, first.signature);
    let mut rig = rig.restart();
    let again = rig.sign(4, &env(320, 1, 1));
    assert_eq!(again.m, first.m);
    assert_eq!(again.e, first.e + 1, "a new leaf after a restart");
}

/// The block again with the same `M` after a restart, once with the envelope signed: the envelope's place is still
/// taken, another one is refused.
#[test]
fn the_same_block_again_leaves_the_envelope_place_taken() {
    let mut rig = Rig::new(1);
    let b = rig.sign(1, &block(320, 1));
    rig.sign(4, &env(320, 1, 1));
    let mut rig = rig.restart();
    let again = rig.sign(1, &block(320, 1));
    assert_eq!(again.m, b.m);
    let before_other = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(1, &block(320, 2))), Refusal::Slashable);
    nothing_written(before_other, &rig);
    let record = rig.store.record(0).expect("key 0");
    assert!(record.last_m[DutyKind::PayloadEnvelope as usize].is_some());
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(4, &env(320, 1, 2))), Refusal::WrongBlock);
    nothing_written(before, &rig);
}

/// A new block's Begin alone, never finished: the old block's envelope is refused.
#[test]
fn a_new_blocks_begin_refuses_the_old_blocks_envelope() {
    let mut rig = Rig::new(1);
    rig.sign(1, &block(320, 1));
    let Reply::Begun(_) = rig.begin(1, &block(321, 2)).expect("begun") else { panic!("not begun") };
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(4, &env(320, 1, 1))), Refusal::WrongBlock);
    nothing_written(before, &rig);
}

/// An attestation and a preference between block and envelope change nothing.
#[test]
fn an_attestation_and_a_preference_between_block_and_envelope_change_nothing() {
    let mut rig = Rig::new(1);
    rig.sign(1, &block(320, 1));
    rig.sign(0, &body(&[10, 11], 1));
    rig.sign(2, &body(&[320], 1));
    let signed = rig.sign(4, &env(320, 1, 1));
    assert!(rig.trees[0].verifies(&signed.m, &signed.signature));
}

/// `SetFee` between Begin and Finish of an envelope: Finish answers `NoOpenEntry`.
#[test]
fn set_fee_between_begin_and_finish_of_an_envelope_answers_no_open_entry() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    rig.sign(1, &block(320, 1));
    let (begun, c) = rig.open_as(4, &env(320, 1, 1));
    rig.admin_act_at(&Act::SetFee { key: 0, s_in: S_IN, address: OTHER }, 11).expect("fee set");
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::NoOpenEntry);
}

/// After an envelope is signed, no other duty frees its place: the same block, envelope 1, attestation,
/// preference, payload attestation; then envelope 2 is `WrongBlock` and nothing is written.
#[test]
fn no_other_duty_frees_a_signed_envelopes_place() {
    let mut rig = Rig::new(1);
    rig.sign(1, &block(320, 1));
    rig.sign(4, &env(320, 1, 1));
    rig.sign(1, &block(320, 1));
    rig.sign(4, &env(320, 1, 1));
    rig.sign(0, &body(&[10, 11], 1));
    rig.sign(2, &body(&[320], 1));
    rig.sign(3, &body(&[320], 1));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(4, &env(320, 1, 2))), Refusal::WrongBlock);
    nothing_written(before, &rig);
}

/// The cache is answered before the rule: block A, its envelope signed, a new block B only begun; envelope A
/// again is the cached signature (§7.5: the same `M` while σ is in RAM).
#[test]
fn the_cache_answers_an_envelope_before_the_rule() {
    let mut rig = Rig::new(1);
    rig.sign(1, &block(320, 1));
    let first = rig.sign(4, &env(320, 1, 1));
    let Reply::Begun(_) = rig.begin(1, &block(321, 2)).expect("begun") else { panic!("not begun") };
    let before = (rig.store.picture(), rig.store.seq());
    let Reply::Signed { signature, .. } = rig.begin(4, &env(320, 1, 1)).expect("from the cache") else { panic!("not signed") };
    assert_eq!(signature, first.signature);
    nothing_written(before, &rig);
}

/// No epoch floor: a block at slot S signed, then an attestation whose source epoch is above S's epoch, then
/// the envelope of the block signs.
#[test]
fn an_envelope_has_no_epoch_floor() {
    let mut rig = Rig::new(1);
    rig.sign(1, &block(320, 1));
    // Slot 320 is epoch 10; source 11 is above that epoch.
    rig.sign(0, &body(&[11, 12], 1));
    let signed = rig.sign(4, &env(320, 1, 1));
    assert!(rig.trees[0].verifies(&signed.m, &signed.signature));
}
