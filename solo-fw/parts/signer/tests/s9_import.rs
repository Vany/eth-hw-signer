//! `ImportTestKey` through ADMIN, done and refused, with the key's leaf range. For the `test-image` feature only.
#![cfg(feature = "test-image")]

mod common;

use common::*;
use solo_api::records::*;
use solo_api::seams::CommitError;
use solo_api::wire::Act;
use solo_api::*;

const AUTH: &[u8] = b"authorized";

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

/// The import of tree `tree` into slot `key`, over `range`, with the path of `path_of`'s leaf and the VRF material
/// the rig gives that slot.
fn import(rig: &Rig, key: KeyId, tree: usize, range: LeafRange, path_of: u32) -> Act {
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
        ceiling: CEILING - 1,
        fee: None,
        cold: false,
    }
}

/// A ready board with tree 1's slot empty, so that the act can fill it.
fn rig() -> Rig {
    let rig = Rig::with(2, |store| store.remove_key(1));
    rig.admin.accept(AUTH);
    rig
}

#[test]
fn import_test_key_is_done() {
    let mut rig = rig();
    assert_eq!(code(rig.key_status(1)), Refusal::UnknownKey);
    rig.events.clear();
    rig.admin_act(&import(&rig, 1, 1, RANGE, RANGE.lo)).expect("imported");
    let store = rig.store.picture();
    let item = store.records.items[1].expect("the item");
    assert_eq!((item.pubkey, item.b, item.range), (rig.trees[1].pubkey(), B, RANGE));
    assert_eq!(store.records.keys[1], Some(KeyRecord::new(RANGE.lo)));
    assert_eq!(rig.events.list().iter().filter(|e| e.starts_with("seal ")).collect::<Vec<_>>(), ["seal Seed", "seal Prf", "seal Vrf"]);
    let mut ceilings = [CEILING; K_MAX];
    ceilings[1] = CEILING - 1;
    assert_eq!(store.records.board.expect("a board").ceilings, ceilings, "the act's, for this key alone");
    let tombstone = store.records.board.expect("a board").tombstones.into_iter().flatten().find(|t| t.slot == Some(1)).expect("the new key's");
    assert_eq!((tombstone.slot, rig.key_status(1).expect("key 1").s_in), (Some(1), tombstone.s_in));
    // Fresh RAM for the slot: a full bucket, the range on KEY_STATUS, and the key signs.
    let status = rig.key_status(1).expect("key 1");
    assert_eq!((status.tokens, status.anomalies, status.next_leaf, status.b, status.range, status.ceiling), (D, 0, RANGE.lo, B, RANGE, CEILING - 1));
    let signed = rig.sign_key(1, 1, &body(&[320], 1));
    assert!(rig.trees[1].verifies(&signed.m, &signed.signature));
    assert_eq!(signed.reveal, Some(rig.reveal(1, 320)));
    assert_eq!(signed.e, RANGE.lo);
    // The nonce goes with the act.
    rig.trees.push(Tree::new([33; 32]));
    let nonce = rig.nonce().expect("a nonce");
    rig.admin(&nonce, &import(&rig, 2, 2, RANGE, RANGE.lo), AUTH).expect("imported");
    assert_eq!(code(rig.admin(&nonce, &import(&rig, 3, 2, RANGE, RANGE.lo), AUTH)), Refusal::BadNonce);
}

/// A range above the first duty leaf: the key starts at its own `lo`, with the path of that leaf.
#[test]
fn import_test_key_with_a_range_above_the_first_leaf() {
    let mut rig = rig();
    let range = LeafRange { lo: GENERAL_START + 1, hi: u64::from(GENERAL_START + 3) };
    rig.admin_act(&import(&rig, 1, 1, range, range.lo)).expect("imported");
    let item = rig.store.picture().records.items[1].expect("the item");
    assert_eq!((item.range, rig.store.record(1)), (range, Some(KeyRecord::new(range.lo))));
    assert_eq!(rig.key_status(1).expect("key 1").range, range);
    // Two leaves to sign at, then `LeavesUsedUp`, with no write.
    let first = rig.sign_key(1, 1, &body(&[320], 1));
    let second = rig.sign_key(1, 1, &body(&[321], 2));
    assert_eq!((first.e, second.e), (range.lo, range.lo + 1));
    assert!(rig.trees[1].verifies(&second.m, &second.signature));
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin_key(1, 1, &body(&[322], 3))), Refusal::LeavesUsedUp);
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
}

#[test]
fn import_test_key_is_refused() {
    let mut rig = rig();
    let good = import(&rig, 1, 1, RANGE, RANGE.lo);
    let Act::ImportTestKey { pubkey, vrf_root, seed, vrf_seed, network, path, fee, cold, .. } = good else { panic!("an import") };
    let with = |key, b, range: LeafRange, pubkey, vrf_root, seed, vrf_seed, network, path: &[Node; H]| {
        let path = *path;
        Act::ImportTestKey { key, b, range, pubkey, vrf_root, seed, vrf_seed, network, path, ceiling: CEILING, fee, cold }
    };
    let mut mainnet = network;
    mainnet.genesis_validators_root = MAINNET_GENESIS_VALIDATORS_ROOT;
    let mut wrong_p = pubkey;
    wrong_p.p[0] ^= 1;
    let mut wrong_root = pubkey;
    wrong_root.root[0] ^= 1;
    let mut wrong_path = path;
    wrong_path[5][9] ^= 1;
    let mut wrong_leaf_path = rig.trees[1].path(1);
    wrong_leaf_path[0][0] ^= 1;
    let mut wrong_seed = seed;
    wrong_seed[0] ^= 1;
    // The path of leaf 2^20 for a range that starts elsewhere.
    let elsewhere = rig.trees[1].path(0);
    let refused: [(Act, Refusal); 14] = [
        (with(1, B, RANGE, pubkey, vrf_root, seed, vrf_seed, mainnet, &path), Refusal::WrongNetwork),
        (with(K_MAX as KeyId, B, RANGE, pubkey, vrf_root, seed, vrf_seed, network, &path), Refusal::ActRefused),
        (with(0, B, RANGE, pubkey, vrf_root, seed, vrf_seed, network, &path), Refusal::ActRefused),
        (with(1, B_MIN - 1, RANGE, pubkey, vrf_root, seed, vrf_seed, network, &path), Refusal::ActRefused),
        (with(1, B_MAX + 1, RANGE, pubkey, vrf_root, seed, vrf_seed, network, &path), Refusal::ActRefused),
        // A range the board doesn't accept: below the first duty leaf, past `2^b`, empty.
        (with(1, B, LeafRange { lo: GENERAL_START - 1, hi: 1 << 21 }, pubkey, vrf_root, seed, vrf_seed, network, &path), Refusal::ActRefused),
        (with(1, B, LeafRange { lo: GENERAL_START, hi: (1 << 21) + 1 }, pubkey, vrf_root, seed, vrf_seed, network, &path), Refusal::ActRefused),
        (with(1, B, LeafRange { lo: GENERAL_START, hi: GENERAL_START as u64 }, pubkey, vrf_root, seed, vrf_seed, network, &path), Refusal::ActRefused),
        // `P` must be `param(seed, b)`; the range's first leaf must climb to the root with the act's path.
        (with(1, B, RANGE, wrong_p, vrf_root, seed, vrf_seed, network, &path), Refusal::ActRefused),
        (with(1, B, RANGE, pubkey, vrf_root, wrong_seed, vrf_seed, network, &path), Refusal::ActRefused),
        (with(1, B, RANGE, wrong_root, vrf_root, seed, vrf_seed, network, &path), Refusal::ActRefused),
        (with(1, B, RANGE, pubkey, vrf_root, seed, vrf_seed, network, &wrong_path), Refusal::ActRefused),
        (with(1, B, RANGE, pubkey, vrf_root, seed, vrf_seed, network, &wrong_leaf_path), Refusal::ActRefused),
        // The path belongs to leaf 2^20 while `lo` is another leaf.
        (with(1, B, LeafRange { lo: GENERAL_START + 1, hi: u64::from(GENERAL_START + 3) }, pubkey, vrf_root, seed, vrf_seed, network, &elsewhere), Refusal::ActRefused),
    ];
    let before = (rig.store.picture(), rig.store.seq());
    for (k, (act, expected)) in refused.iter().enumerate() {
        let nonce = rig.nonce().expect("a nonce");
        rig.events.clear();
        assert_eq!(code(rig.admin(&nonce, act, AUTH)), *expected, "{act:?}");
        assert_eq!((rig.store.picture(), rig.store.seq()), before);
        // The first eight are refused before the seed is used.
        assert_eq!(rig.events.list().iter().any(|e| e == "param"), k >= 8, "{act:?}");
    }
    // The vault can't seal: nothing written.
    let nonce = rig.nonce().expect("a nonce");
    rig.vault.fail_seal();
    assert_eq!(code(rig.admin(&nonce, &good, AUTH)), Refusal::VaultFailed);
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    // The store's word: `RetryLater` is `Busy`, `Value` is `ActRefused`.
    let nonce = rig.nonce().expect("a nonce");
    rig.store.cut(1, CommitError::RetryLater, Cut::Unwritten);
    assert_eq!(code(rig.admin(&nonce, &good, AUTH)), Refusal::Busy);
    let nonce = rig.nonce().expect("a nonce");
    rig.store.cut(1, CommitError::Value, Cut::Unwritten);
    assert_eq!(code(rig.admin(&nonce, &good, AUTH)), Refusal::ActRefused);
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    // With the feature, nothing stopped it but those.
    let nonce = rig.nonce().expect("a nonce");
    rig.admin(&nonce, &good, AUTH).expect("imported");
}
