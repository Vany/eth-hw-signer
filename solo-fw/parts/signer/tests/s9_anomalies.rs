//! Anomalies: a wrong message counts nothing, four bad counters freeze the key, a pending anomaly waits for a
//! token, and a store that says `RetryLater`.
mod common;

use common::*;
use solo_api::records::*;
use solo_api::seams::CommitError;
use solo_api::wire::{Act, Begun};
use solo_api::*;

const ATT: [u64; 2] = [10, 11];

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

fn counts(rig: &mut Rig) -> (u32, u32, Phase) {
    let status = rig.key_status(0).expect("key 0");
    let record = rig.store.record(0).expect("key 0");
    (status.anomalies, record.anomalies, record.phase)
}

#[test]
fn a_wrong_message_ten_times_counts_nothing() {
    let mut rig = Rig::new(1);
    let (begun, c) = rig.open(&body(&ATT, 1));
    let (other, before) = (rig.message(0, &body(&[10, 12], 2)), (rig.store.picture(), rig.store.seq()));
    for _ in 0..10 {
        assert_eq!(code(rig.finish(0, begun.e, &other, c)), Refusal::WrongMessage);
    }
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    assert_eq!(counts(&mut rig), (0, 0, Phase::Active));
    // Then the right one signs.
    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })));
    assert_eq!(counts(&mut rig), (0, 0, Phase::Active));
}

#[test]
fn four_bad_counters_freeze_the_key() {
    let mut rig = Rig::new(1);
    for n in 1..=4u32 {
        let (begun, c) = rig.open(&body(&[10, 10 + u64::from(n)], n as u8));
        assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::BadCounter, "counter {n}");
        let phase = if n < 4 { Phase::Active } else { Phase::FrozenAnomaly };
        assert_eq!(counts(&mut rig), (n, n, phase), "counter {n}");
    }
    // Begin says `KeyFrozen`; a restart doesn't help.
    assert_eq!(code(rig.begin(0, &body(&[10, 20], 1))), Refusal::KeyFrozen);
    let mut rig = rig.restart();
    assert_eq!(code(rig.begin(0, &body(&[10, 20], 1))), Refusal::KeyFrozen);
    assert_eq!(counts(&mut rig), (4, 4, Phase::FrozenAnomaly));
    // Unfreeze does: the base moves to the sum, the key is active, nothing is past the base.
    rig.admin_act(&Act::Unfreeze { key: 0 }).expect("unfrozen");
    let record = rig.store.record(0).expect("key 0");
    assert_eq!((record.anomalies, record.anomaly_base, record.phase), (4, 4, Phase::Active));
    assert_eq!(counts(&mut rig).0, 0);
    assert!(matches!(rig.begin(0, &body(&[10, 20], 1)), Ok(Reply::Begun(_))));
    // Unfreeze again is refused: the key isn't frozen.
    assert_eq!(code(rig.admin_act(&Act::Unfreeze { key: 0 })), Refusal::ActRefused);
}

/// An open entry, a bad counter refused, and nothing in the bucket: the anomaly is pending.
fn pending_with_empty_bucket(rig: &mut Rig) -> (Begun, u32) {
    rig.spend(D - 1);
    let (begun, c) = rig.open(&body(&[10, 2000], 1));
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 0);
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::BadCounter);
    // Pending: the status counts it, the store doesn't yet.
    assert_eq!(counts(rig), (1, 0, Phase::Active));
    (begun, c)
}

#[test]
fn a_bad_counter_with_an_empty_bucket_waits_for_a_token() {
    let mut rig = Rig::new(1);
    let (begun, c) = pending_with_empty_bucket(&mut rig);
    // No token: the gate refuses, and nothing is written.
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::NoToken);
    assert_eq!(code(rig.begin(0, &body(&[10, 2001], 1))), Refusal::NoToken);
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    assert_eq!(counts(&mut rig), (1, 0, Phase::Active));
    assert_eq!(rig.key_status(0).expect("key 0").cap_refusals, 2);
    // Time gives a token: the next request writes the anomaly, once, and goes on to sign.
    rig.tick.set(T0 + E_MIN / 3);
    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })));
    assert_eq!(counts(&mut rig), (1, 1, Phase::Active));
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 0);
    // Much later, another signature: still one.
    rig.tick.set(T0 + 10 * E_MIN);
    rig.sign(0, &body(&[10, 2002], 1));
    assert_eq!(counts(&mut rig), (1, 1, Phase::Active));
    // Empty at the signature, 29 tokens refilled by then, one for the signature.
    assert_eq!(rig.store.record(0).expect("key 0").bucket, 28 << 32);
}

#[test]
fn a_store_that_says_retry_later_to_the_gate() {
    // The same, with a store that answers `RetryLater` to the gate's first try: `Busy`, then exactly one anomaly.
    let mut rig = Rig::new(1);
    let (begun, c) = pending_with_empty_bucket(&mut rig);
    rig.tick.set(T0 + E_MIN / 3);
    rig.store.cut(1, CommitError::RetryLater, Cut::Unwritten);
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::Busy);
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    assert_eq!(counts(&mut rig), (1, 0, Phase::Active));
    // The token stayed: the next request writes the anomaly and signs.
    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })));
    assert_eq!(counts(&mut rig), (1, 1, Phase::Active));
}

#[test]
fn a_store_that_says_retry_later_to_the_step() {
    // `RetryLater` to the anomaly's own commit: the step's refusal comes back, the anomaly is pending, and the next
    // request writes exactly one.
    let mut rig = Rig::new(1);
    let (begun, c) = rig.open(&body(&ATT, 1));
    rig.store.cut(1, CommitError::RetryLater, Cut::Unwritten);
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::BadCounter);
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    assert_eq!(counts(&mut rig), (1, 0, Phase::Active));
    // The failed commit took no token: the bucket is as Begin left it.
    assert_eq!(rig.key_status(0).expect("key 0").tokens, D - 1);
    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })));
    assert_eq!(counts(&mut rig), (1, 1, Phase::Active));
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 33);
}

#[test]
fn a_lost_answer_is_counted_once() {
    // The anomaly's commit was written and the answer lost: the retry writes the same number.
    let mut rig = Rig::new(1);
    let (begun, c) = rig.open(&body(&ATT, 1));
    rig.store.cut(1, CommitError::Flash, Cut::Written);
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::BadCounter);
    assert_eq!(counts(&mut rig), (2, 1, Phase::Active));
    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })));
    assert_eq!(counts(&mut rig), (1, 1, Phase::Active));
}
