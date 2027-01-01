//! `Release` (§6.2): the slot of a key in any phase is emptied, named by the hash of its public key; the tombstone
//! stays without its slot, its floors brought up to date. A freed slot takes a new key, which the old `s_in` doesn't
//! reach (the `test-image` feature).
mod common;

use common::*;
use solo_api::records::*;
#[cfg(feature = "test-image")]
use solo_api::seams::CommitError;
use solo_api::wire::Act;
#[cfg(feature = "test-image")]
use solo_api::wire::{Extension, Fee};
use solo_api::*;

const AUTH: &[u8] = b"authorized";

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

fn release(pubkey_hash: [u8; 32], s_in: u64) -> Act {
    Act::Release { pubkey_hash, s_in }
}

#[cfg(feature = "test-image")]
fn extend(key: usize, s_in: u64, epoch: u64) -> Act {
    let mut entries = [None; K_MAX];
    entries[key] = Some(Extension { s_in, epoch });
    Act::Extend { entries }
}

/// Active, cold, frozen and damaged: one commit empties the slot, the ceiling is 0, the tombstone keeps its hash and
/// `s_in` with the record's floors and no slot; the key in the other slot is untouched and signs on.
#[test]
fn release_empties_the_slot_of_a_key_in_any_phase() {
    for phase in [Phase::Active, Phase::Cold, Phase::FrozenAnomaly, Phase::FrozenDamage, Phase::Retired] {
        let mut rig = Rig::with(2, |store| {
            store.edit_record(0, |r| {
                (r.phase, r.next_leaf, r.marks.block_slot_next, r.marks.att_source_min) = (phase, RANGE.lo + 150, 200, 9);
            });
            let mut ceilings = [CEILING; K_MAX];
            ceilings[0] = CEILING + 5;
            let board = store.board().expect("a board");
            store.set_board(BoardRecord { ceilings, ..board });
        });
        rig.admin.accept(AUTH);
        let (hash, s_in) = (rig.key_hash(0), rig.key_status(0).expect("key 0").s_in);
        let other = (rig.store.record(1), rig.key_hash(1));
        rig.admin_act(&release(hash, s_in)).expect("released");
        let store = rig.store.picture();
        assert!(store.records.keys[0].is_none() && store.records.items[0].is_none(), "{phase:?}: the slot is empty");
        let board = store.records.board.expect("a board");
        let tomb = board.tombstones.iter().flatten().find(|t| t.pubkey_hash == hash).expect("the tombstone");
        assert_eq!((tomb.slot, tomb.s_in, tomb.next_leaf, tomb.marks.block_slot_next, tomb.marks.att_source_min), (None, s_in, RANGE.lo + 150, 200, 9), "{phase:?}");
        let mut ceilings = [CEILING; K_MAX];
        ceilings[0] = 0;
        assert_eq!(board.ceilings, ceilings, "{phase:?}: the slot's ceiling is 0, the other's stays");
        assert_eq!((rig.store.record(1), rig.key_hash(1), board.tombstones.iter().flatten().find(|t| t.pubkey_hash == other.1).and_then(|t| t.slot)), (other.0, other.1, Some(1)), "{phase:?}: key 1 is untouched");
        assert_eq!(rig.store.seq(), 1, "{phase:?}: one commit");
        assert_eq!(code(rig.key_status(0)), Refusal::UnknownKey, "{phase:?}");
        assert_eq!(code(rig.begin_key(0, 0, &body(&[10, 11], 1))), Refusal::UnknownKey, "{phase:?}");
        let signed = rig.sign_key(1, 0, &body(&[10, 11], 1));
        assert!(rig.trees[1].verifies(&signed.m, &signed.signature), "{phase:?}: key 1 signs on");
    }
}

/// A damaged key whose item doesn't read is released by its tombstone alone; `KEY_STATUS` has nothing to say about it.
#[test]
fn a_key_whose_item_does_not_read_is_released() {
    let mut rig = Rig::with(2, |store| {
        store.edit_record(0, |r| r.phase = Phase::FrozenDamage);
        store.remove_item(0);
    });
    rig.admin.accept(AUTH);
    assert_eq!(code(rig.key_status(0)), Refusal::UnknownKey);
    let hash = rig.key_hash(0);
    rig.admin_act(&release(hash, S_IN)).expect("released");
    let store = rig.store.picture();
    assert!(store.records.keys[0].is_none() && store.records.items[0].is_none());
    let board = store.records.board.expect("a board");
    let tomb = board.tombstones.iter().flatten().find(|t| t.pubkey_hash == hash).expect("the tombstone");
    assert_eq!((tomb.slot, tomb.s_in, board.ceilings[0], board.ceilings[1]), (None, S_IN, 0, CEILING));
    assert_eq!(rig.store.seq(), 1);
}

/// A wrong `s_in`, or a hash the board doesn't know: `ActRefused`, nothing written. Twice: the second is refused, as
/// the tombstone names no slot now.
#[test]
fn release_is_refused() {
    let mut rig = Rig::new(2);
    rig.admin.accept(AUTH);
    let before = (rig.store.picture(), rig.store.seq());
    for s_in in [S_IN + 1, S_IN - 1, 0] {
        assert_eq!(code(rig.admin_act(&release(rig.key_hash(0), s_in))), Refusal::ActRefused, "s_in {s_in}");
    }
    assert_eq!(code(rig.admin_act(&release([9; 32], S_IN))), Refusal::ActRefused, "a hash the board doesn't know");
    assert_eq!(code(rig.admin_act(&release(rig.key_hash(1), S_IN))), Refusal::ActRefused, "key 1's hash with key 0's s_in");
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    rig.admin_act(&release(rig.key_hash(0), S_IN)).expect("released");
    let after = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.admin_act(&release(rig.key_hash(0), S_IN))), Refusal::ActRefused, "twice");
    assert_eq!((rig.store.picture(), rig.store.seq()), after);
    assert!(rig.key_status(1).is_ok(), "key 1 is still there");
}

/// The import of slot 0's tree into slot 0, over the whole range from its first leaf.
#[cfg(feature = "test-image")]
fn import(rig: &Rig) -> Act {
    Act::ImportTestKey {
        key: 0,
        b: B,
        range: RANGE,
        pubkey: rig.trees[0].pubkey(),
        vrf_root: vrf_root(&vrf_seed(0)),
        seed: rig.trees[0].seed,
        vrf_seed: vrf_seed(0),
        network: NETWORK,
        path: rig.trees[0].path(0),
        ceiling: CEILING,
        fee: Some(Fee { address: FEE, at: 1 }),
        cold: false,
    }
}

/// The released key itself doesn't come back: its leaves up to `next_leaf` are used, and an import would start at `lo`.
#[cfg(feature = "test-image")]
#[test]
fn a_released_key_is_not_imported_again() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let signed = rig.sign_key(0, 0, &body(&[10, 11], 1));
    assert_eq!(signed.e, RANGE.lo);
    rig.admin_act(&release(rig.key_hash(0), S_IN)).expect("released");
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.admin_act_at(&import(&rig), 10)), Refusal::ActRefused);
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    assert_eq!(code(rig.key_status(0)), Refusal::UnknownKey);
}

/// `Release` empties the slot's RAM: the old key's cached signature is no answer for the next key in the slot, also
/// when that key's import was written and its answer lost, which leaves the RAM as `Release` left it, and when the
/// `Release`'s own answer was lost too.
#[cfg(feature = "test-image")]
#[test]
fn release_leaves_no_cached_signature_to_the_next_key() {
    for lost in [false, true] {
        let mut rig = Rig::new(1);
        rig.admin.accept(AUTH);
        let duty = body(&[10, 11], 1);
        rig.sign_key(0, 0, &duty);
        let order = release(rig.key_hash(0), S_IN);
        if lost {
            rig.store.cut(1, CommitError::Flash, Cut::Written);
            assert_eq!(code(rig.admin_act(&order)), Refusal::CommitFailed);
        } else {
            rig.admin_act(&order).expect("released");
        }
        rig.trees[0] = Tree::new([77; 32]);
        rig.store.cut(1, CommitError::Flash, Cut::Written);
        assert_eq!(code(rig.admin_act_at(&import(&rig), 10)), Refusal::CommitFailed);
        assert_eq!(rig.store.record(0).expect("the import was written").next_leaf, RANGE.lo);
        let Reply::Begun(begun) = rig.begin_key(0, 0, &duty).expect("an answer") else { panic!("the old key's signature, lost {lost}") };
        assert_eq!(begun.e, RANGE.lo, "a leaf of the new key");
    }
}

/// The freed slot takes a new key; an `Extend` for the old `s_in` doesn't reach it, for the new one does; the new key
/// signs, and the old key's hash releases nothing.
#[cfg(feature = "test-image")]
#[test]
fn a_freed_slot_takes_a_new_key_that_the_old_s_in_doesnt_reach() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let (old, old_hash) = (rig.key_status(0).expect("key 0").s_in, rig.key_hash(0));
    rig.admin_act(&release(old_hash, old)).expect("released");
    // A key the board never held; the rig signs with this tree for slot 0 from now on.
    rig.trees[0] = Tree::new([77; 32]);
    let new_hash = rig.key_hash(0);
    rig.admin_act_at(&import(&rig), 10).expect("imported into the freed slot");
    let new = rig.key_status(0).expect("the new key").s_in;
    assert_ne!((new, new_hash), (old, old_hash));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.admin_act(&extend(0, old, CEILING + 1))), Refusal::ActRefused, "the old s_in");
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    rig.admin_act(&extend(0, new, CEILING + 1)).expect("extended");
    assert_eq!(rig.key_status(0).expect("the new key").ceiling, CEILING + 1);
    let board = rig.store.board().expect("a board");
    let slot_of = |hash: [u8; 32]| board.tombstones.iter().flatten().find(|t| t.pubkey_hash == hash).and_then(|t| t.slot);
    assert_eq!((slot_of(old_hash), slot_of(new_hash)), (None, Some(0)), "the old tombstone has no slot, the new one has");
    let signed = rig.sign_key(0, 1, &body(&[320], 1));
    assert!(rig.trees[0].verifies(&signed.m, &signed.signature), "the new key signs, at the range's first leaf");
    assert_eq!((signed.e, signed.reveal), (GENERAL_START, Some(rig.reveal(0, 320))));
    assert_eq!(code(rig.admin_act(&release(old_hash, old))), Refusal::ActRefused, "the old key's hash releases nothing");
    rig.admin_act(&release(new_hash, new)).expect("the new key is released by its own hash");
    assert_eq!(code(rig.key_status(0)), Refusal::UnknownKey);
}
