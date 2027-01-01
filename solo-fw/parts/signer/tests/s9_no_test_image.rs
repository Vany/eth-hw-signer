//! Without the feature `test-image`, `ImportTestKey` is `ActRefused` before anything else, and writes nothing.
#![cfg(not(feature = "test-image"))]

mod common;

use common::*;
use solo_api::wire::{Act, ADMIN};
use solo_api::*;

const AUTH: &[u8] = b"authorized";

#[test]
fn import_test_key_is_refused_without_the_feature() {
    let mut rig = Rig::with(2, |store| store.remove_key(1));
    rig.admin.accept(AUTH);
    let act = Act::ImportTestKey {
        key: 1,
        b: B,
        range: RANGE,
        pubkey: rig.trees[1].pubkey(),
        vrf_root: vrf_root(&vrf_seed(1)),
        seed: rig.trees[1].seed,
        vrf_seed: vrf_seed(1),
        network: NETWORK,
        path: rig.trees[1].path(0),
        ceiling: CEILING,
        fee: None,
        cold: false,
    };
    let (before, seals) = ((rig.store.picture(), rig.store.seq()), rig.events.count("seal "));
    let nonce = rig.nonce().expect("a nonce");
    let answer = rig.admin(&nonce, &act, AUTH);
    assert_eq!(answer.as_ref().map(|_| ()).map_err(|r| *r), Err(Refusal::ActRefused));
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    // The nonce was dropped before the act ran, as for every authorized act.
    assert_eq!(rig.admin(&nonce, &act, AUTH).map_err(|r| r), Err(Refusal::BadNonce));
    // Nothing was sealed for it.
    assert_eq!(rig.events.count("seal "), seals);
    assert_eq!(rig.call(ADMIN, &[1u8, 0]), Err(Refusal::BadRequest));
}
