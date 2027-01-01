//! A cold import (§5.3), for the `test-image` feature only: the copy sleeps with no ceiling and `next_leaf` 0, its
//! seed and path checked at `range.lo` as for any import; Begin and Finish are `KeyInactive`.
#![cfg(feature = "test-image")]

mod common;

use common::*;
use solo_api::records::*;
use solo_api::wire::{Act, Extension, Fee};
use solo_api::*;

const AUTH: &[u8] = b"authorized";
const OTHER: [u8; 20] = [0xEE; 20];

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

/// The cold import of tree `tree` into slot `key`, over `range`, with the path of `path_of`'s leaf.
fn cold_import(rig: &Rig, key: KeyId, tree: usize, range: LeafRange, path_of: u32, ceiling: u64, fee: Option<Fee>) -> Act {
    Act::ImportTestKey {
        key,
        b: B,
        range,
        pubkey: rig.trees[tree].pubkey(),
        vrf_root: vrf_root(&vrf_seed(key)),
        seed: rig.trees[tree].seed,
        vrf_seed: vrf_seed(key),
        network: NETWORK,
        path: rig.trees[tree].path(path_of - GENERAL_START),
        ceiling,
        fee,
        cold: true,
    }
}

/// A ready board with tree 1's slot empty, so that the act can fill it.
fn ready() -> Rig {
    let rig = Rig::with(2, |store| store.remove_key(1));
    rig.admin.accept(AUTH);
    rig
}

/// The copy sleeps: the record is a fresh one at leaf 0 in phase `Cold`, the fee as for any import, no ceiling; Begin
/// and Finish are `KeyInactive`, and it gets no ceiling from an `Extend`.
#[test]
fn a_cold_import_sleeps() {
    let mut rig = ready();
    rig.admin_act_at(&cold_import(&rig, 1, 1, RANGE, RANGE.lo, 0, Some(Fee { address: OTHER, at: 4 })), 10).expect("imported");
    let store = rig.store.picture();
    assert_eq!(store.records.keys[1], Some(KeyRecord { phase: Phase::Cold, fee: Some(OTHER), fee_at: 4, ..KeyRecord::new(0) }));
    assert_eq!(store.records.items[1].expect("the item").range, RANGE);
    let mut ceilings = [CEILING; K_MAX];
    ceilings[1] = 0;
    let board = store.records.board.expect("a board");
    assert_eq!((board.ceilings, board.tombstones.iter().flatten().find(|t| t.slot == Some(1)).map(|t| t.next_leaf)), (ceilings, Some(0)));
    let status = rig.key_status(1).expect("key 1");
    assert_eq!((status.phase, status.ceiling, status.next_leaf, status.tokens, status.range, status.fee), (Phase::Cold as u8, 0, 0, D, RANGE, Some(Fee { address: OTHER, at: 4 })));
    // The gate, before the path or the ceiling is looked at: a BEGIN with the path of the range's `lo`.
    for kind in 0..=3 {
        let body = if kind == 0 { body(&[10, 11], 1) } else { body(&[320], 1) };
        assert_eq!(code(rig.begin_at(1, kind, &body, RANGE.lo)), Refusal::KeyInactive, "kind {kind}");
    }
    assert_eq!(code(rig.finish(1, RANGE.lo, &[0; 40], 0)), Refusal::KeyInactive);
    assert_eq!(rig.store.record(1).expect("key 1").next_leaf, 0, "nothing moved");
    let mut entries = [None; K_MAX];
    entries[1] = Some(Extension { s_in: status.s_in, epoch: 5 });
    assert_eq!(code(rig.admin_act(&Act::Extend { entries })), Refusal::ActRefused, "a sleeping copy gets no ceiling");
    // Without a fee: none, never set.
    let mut rig = ready();
    rig.admin_act(&cold_import(&rig, 1, 1, RANGE, RANGE.lo, 0, None)).expect("imported");
    assert_eq!(rig.store.record(1), Some(KeyRecord { phase: Phase::Cold, ..KeyRecord::new(0) }));
    assert_eq!(rig.key_status(1).expect("key 1").fee, None);
}

/// A ceiling beside `cold` is refused; so is everything an active import is refused for: the seed and the path at
/// `range.lo`, a fee at 0 or above the order's time. Nothing is written.
#[test]
fn a_cold_import_is_refused() {
    let mut rig = ready();
    let good = cold_import(&rig, 1, 1, RANGE, RANGE.lo, 0, None);
    let Act::ImportTestKey { key, b, range, pubkey, vrf_root, seed, vrf_seed, network, path, cold, .. } = good else { panic!("an import") };
    let with = |ceiling: u64, path: [Node; H], seed: [u8; 32], fee: Option<Fee>| Act::ImportTestKey {
        key, b, range, pubkey, vrf_root, seed, vrf_seed, network, path, ceiling, fee, cold,
    };
    let mut wrong_path = path;
    wrong_path[5][9] ^= 1;
    let mut wrong_seed = seed;
    wrong_seed[0] ^= 1;
    let picture = rig.store.picture();
    let refused: [(Act, &str); 6] = [
        (with(1, path, seed, None), "a ceiling of 1 beside cold"),
        (with(CEILING, path, seed, None), "the rig's ceiling beside cold"),
        (with(0, path, seed, Some(Fee { address: OTHER, at: 0 })), "a fee at time 0"),
        (with(0, path, seed, Some(Fee { address: OTHER, at: 11 })), "a fee above the order's time"),
        (with(0, wrong_path, seed, None), "a wrong path"),
        (with(0, path, wrong_seed, None), "a wrong seed"),
    ];
    for (k, (act, what)) in refused.iter().enumerate() {
        let nonce = rig.nonce().expect("a nonce");
        rig.events.clear();
        assert_eq!(code(rig.admin_at(&nonce, act, AUTH, 10)), Refusal::ActRefused, "{what}");
        assert_eq!(rig.store.picture(), picture, "{what}");
        // A ceiling beside `cold` is refused before the seed is used, as the fee's time is; the path and the seed
        // are looked at through it.
        assert_eq!(rig.events.list().iter().any(|e| e == "param"), k >= 4, "{what}");
    }
    assert_eq!(code(rig.key_status(1)), Refusal::UnknownKey);
}

/// A range above the first leaf: the record still says `next_leaf` 0, the item has the range, and the path is the one
/// of the range's `lo` leaf or the act is refused.
#[test]
fn a_cold_import_of_a_range_above_the_first_leaf() {
    let range = LeafRange { lo: GENERAL_START + 1, hi: u64::from(GENERAL_START + 3) };
    let mut rig = ready();
    rig.admin_act_at(&cold_import(&rig, 1, 1, range, range.lo, 0, None), 10).expect("imported");
    assert_eq!(rig.store.record(1), Some(KeyRecord { phase: Phase::Cold, ..KeyRecord::new(0) }));
    assert_eq!(rig.store.picture().records.items[1].expect("the item").range, range);
    assert_eq!(rig.key_status(1).expect("key 1").range, range);
    let mut rig = ready();
    let picture = rig.store.picture();
    assert_eq!(code(rig.admin_act(&cold_import(&rig, 1, 1, range, GENERAL_START, 0, None))), Refusal::ActRefused, "the path of leaf 2^20 while lo is another leaf");
    assert_eq!(rig.store.picture(), picture);
}
