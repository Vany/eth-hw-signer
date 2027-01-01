//! The epoch floor for slot duties (§7.1): a block, a preference or a payload attestation of an epoch below the
//! source mark is `Slashable`, whatever its own mark says; the same-message exception goes past it. The floor under a
//! later fork stands in s9_recover.rs, after the `Recover` that raises it.
mod common;

use common::*;
use solo_api::*;

const FIRST: u32 = GENERAL_START;
/// Slots per epoch of the rig's schedule.
const SPE: u64 = 32;
const _: () = assert!(SLOTS_PER_EPOCH == 32);

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

/// With a source mark of 9: a block, a preference and a payload attestation are `Slashable` in every slot below epoch
/// 9, the duty's own mark being 0, and sign in the first slot of epoch 9.
#[test]
fn a_slot_duty_below_the_source_mark_is_slashable() {
    for kind in 1..=3 {
        let mut rig = Rig::with(1, |store| store.edit_record(0, |r| r.marks.att_source_min = 9));
        let marks = rig.store.record(0).expect("key 0").marks;
        assert_eq!((marks.block_slot_next, marks.prefs_slot_next, marks.ptc_slot_next, marks.att_source_min), (0, 0, 0, 9), "kind {kind}: the duty's own mark is 0");
        for slot in [0, 1, 8 * SPE, 8 * SPE + 31] {
            let before = (rig.store.picture(), rig.store.seq());
            assert_eq!(code(rig.begin(kind, &body(&[slot], 1))), Refusal::Slashable, "kind {kind}, slot {slot}");
            assert_eq!((rig.store.picture(), rig.store.seq()), before, "kind {kind}, slot {slot}");
        }
        let signed = rig.sign(kind, &body(&[9 * SPE], 1));
        assert_eq!(signed.e, FIRST, "kind {kind}: the first slot of epoch 9 signs");
        assert!(rig.trees[0].verifies(&signed.m, &signed.signature));
    }
}

/// An honest block whose epoch is one above the last source signs. After a later attestation raised the source past
/// that epoch, another block there is `Slashable`, and the same block again is the exception's: it signs, at a new leaf.
#[test]
fn the_same_block_again_after_a_later_attestation_is_the_exception() {
    let mut rig = Rig::new(1);
    rig.sign(0, &body(&[8, 9], 1));
    let block = body(&[9 * SPE], 1);
    let first = rig.sign(1, &block);
    let marks = rig.key_status(0).expect("key 0").marks;
    assert_eq!((first.e, marks.att_source_min, marks.block_slot_next), (FIRST + 1, 8, 9 * SPE + 1), "epoch 9 is one above the source 8: honest");
    rig.sign(0, &body(&[10, 11], 1));
    assert_eq!(rig.key_status(0).expect("key 0").marks.att_source_min, 10, "the source is past the block's epoch");
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(1, &body(&[9 * SPE + 1], 2))), Refusal::Slashable, "another block of epoch 9");
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    let Reply::Begun(again) = rig.begin(1, &block).expect("the same block again: the exception") else { panic!("not begun") };
    assert_eq!(again.e, FIRST + 3, "a new leaf: attestation, block, attestation, this");
    let c = rig.grind(0, again.e, &again.m, &again.r0);
    let Reply::Signed { signature, .. } = rig.finish(0, again.e, &again.m, c).expect("signed") else { panic!("not signed") };
    assert!(rig.trees[0].verifies(&again.m, &signature));
    assert_eq!(rig.store.record(0).expect("key 0").last_m[1], Some(again.m));
}
