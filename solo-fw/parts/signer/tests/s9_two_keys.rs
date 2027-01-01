//! Two keys at once.
mod common;

use common::*;
use solo_api::*;

const ATT: [u64; 2] = [10, 11];
const FIRST: u32 = GENERAL_START;

#[test]
fn begin_a_begin_b_finish_a_finish_b_both_sign() {
    let mut rig = Rig::new(2);
    let (b1, b2) = (body(&ATT, 1), body(&[10, 12], 2));
    let Reply::Begun(a) = rig.begin_key(0, 0, &b1).expect("begun A") else { panic!() };
    let Reply::Begun(b) = rig.begin_key(1, 0, &b2).expect("begun B") else { panic!() };
    assert_eq!((a.e, b.e), (FIRST, FIRST), "each key at its own first leaf");
    assert_ne!(a.r0, b.r0);
    let (ca, cb) = (rig.grind(0, a.e, &a.m, &a.r0), rig.grind(1, b.e, &b.m, &b.r0));
    let Reply::Signed { signature: sa, .. } = rig.finish(0, a.e, &a.m, ca).expect("A signs") else { panic!() };
    let Reply::Signed { signature: sb, .. } = rig.finish(1, b.e, &b.m, cb).expect("B signs") else { panic!() };
    assert!(rig.trees[0].verifies(&a.m, &sa) && !rig.trees[0].verifies(&b.m, &sa));
    assert!(rig.trees[1].verifies(&b.m, &sb) && !rig.trees[1].verifies(&a.m, &sb));
    // Each record is its own.
    let (ra, rb) = (rig.store.record(0).expect("A"), rig.store.record(1).expect("B"));
    assert_eq!((ra.next_leaf, ra.last_m[0]), (FIRST + 1, Some(a.m)));
    assert_eq!((rb.next_leaf, rb.last_m[0]), (FIRST + 1, Some(b.m)));
    assert_eq!((ra.bucket, rb.bucket), (u64::from(D - 1) << 32, u64::from(D - 1) << 32));
    // The cache is per key: A's message again is answered from A's cache, and nothing is written; a later message
    // of B gets a new leaf of B.
    let before = (rig.store.picture(), rig.store.seq());
    let Reply::Signed { signature: again, .. } = rig.begin_key(0, 0, &b1).expect("from the cache") else { panic!() };
    assert_eq!((again, (rig.store.picture(), rig.store.seq())), (sa, before));
    let Reply::Begun(next) = rig.begin_key(1, 0, &body(&[10, 13], 3)).expect("a new leaf for B") else { panic!() };
    assert_eq!(next.e, FIRST + 1);
}
