//! The fee recipient (§7.1): `SetFee` done and refused, the pending anomalies kept through its commit, a lost
//! answer; the import's fee; what `KEY_STATUS` shows. Begin's `WrongFee` is here too.
mod common;

use common::*;
use solo_api::records::*;
use solo_api::seams::CommitError;
use solo_api::wire::{Act, Fee};
use solo_api::*;

const AUTH: &[u8] = b"authorized";
/// Another address than the rig's keys start with.
const OTHER: [u8; 20] = [0xEE; 20];

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

/// A `SetFee` of key 0, whose `s_in` is the rig's.
fn set_fee(address: [u8; 20]) -> Act {
    Act::SetFee { key: 0, s_in: S_IN, address }
}

fn fee_of(rig: &Rig) -> (Option<[u8; 20]>, u64) {
    let record = rig.store.record(0).expect("key 0");
    (record.fee, record.fee_at)
}

/// A preference of `slot`, paying the rig's address, or `[0xEE; 20]` when `other`.
fn preferences(slot: u64, other: bool) -> Vec<u8> {
    body(&[slot], u8::from(other) * 0xEE)
}

/// The stage of key 0's entry.
fn stage(rig: &Rig) -> Stage {
    rig.store.record(0).expect("key 0").in_flight.expect("the entry").stage
}

/// The right address signs. The other one, and any address while `fee` is `None`: `WrongFee`, a plain refusal: the
/// store's picture, the tokens and the anomalies as they were. No other duty looks at `fee`.
#[test]
fn a_preference_pays_the_address_the_admin_set() {
    let mut rig = Rig::new(1);
    let signed = rig.sign(2, &preferences(8, false));
    assert!(rig.trees[0].verifies(&signed.m, &signed.signature));
    let before = (rig.store.picture(), rig.store.seq(), rig.key_status(0).expect("key 0"));
    rig.events.clear();
    assert_eq!(code(rig.begin(2, &preferences(9, true))), Refusal::WrongFee);
    assert_eq!((rig.store.picture(), rig.store.seq(), rig.key_status(0).expect("key 0")), before);
    assert!(!rig.events.list().iter().any(|e| e.starts_with("commit") || e.starts_with("open ")), "no commit, no secret");
    // The address is asked before the token: with an empty bucket it is `WrongFee` all the same, and nothing is counted.
    let mut rig = Rig::new(1);
    rig.spend(D - 1);
    rig.open(&body(&[10, 2000], 1));
    let before = rig.key_status(0).expect("key 0");
    assert_eq!(before.tokens, 0);
    assert_eq!(code(rig.begin(2, &preferences(9, true))), Refusal::WrongFee);
    assert_eq!(rig.key_status(0).expect("key 0"), before);
    // With no address set, any address is refused; the other duties of the key sign.
    let mut rig = Rig::with(1, |store| store.edit_record(0, |k| k.fee = None));
    let before = rig.store.picture();
    for other in [false, true] {
        assert_eq!(code(rig.begin(2, &preferences(8, other))), Refusal::WrongFee, "other {other}");
    }
    assert_eq!(rig.store.picture(), before);
    for (kind, body) in [(0, body(&[10, 11], 1)), (1, body(&[320], 1)), (3, body(&[320], 1))] {
        let signed = rig.sign(kind, &body);
        assert!(rig.trees[0].verifies(&signed.m, &signed.signature), "kind {kind}");
    }
}

/// Sent again: a preference is signed; `SetFee` to the other address; the same Begin again, which the cache could
/// answer: `WrongFee`. Back to the first address: the same Begin is the cache's signature again.
#[test]
fn a_preference_sent_again_is_refused_once_the_address_changed() {
    let mut rig = Rig::new(1);
    let first = rig.sign(2, &preferences(8, false));
    rig.admin_act_at(&set_fee(OTHER), 5).expect("set");
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.begin(2, &preferences(8, false))), Refusal::WrongFee);
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    rig.admin_act_at(&set_fee(FEE), 6).expect("set");
    let before = (rig.store.picture(), rig.store.seq());
    let Reply::Signed { signature, reveal } = rig.begin(2, &preferences(8, false)).expect("from the cache") else { panic!("not signed") };
    assert_eq!((signature, reveal, (rig.store.picture(), rig.store.seq())), (first.signature, None, before));
}

/// Open, not finished; `SetFee` to the other address: the entry is `Used`, `Finish` gives `NoOpenEntry`, the same
/// Begin `WrongFee`; a preference of the new address signs at the next leaf. The same with an attestation open: its
/// Begin again signs at a new leaf.
#[test]
fn an_open_entry_is_used_up_when_the_address_changes() {
    let mut rig = Rig::new(1);
    let (begun, c) = rig.open_as(2, &preferences(8, false));
    rig.admin_act_at(&set_fee(OTHER), 5).expect("set");
    let entry = rig.store.record(0).expect("key 0").in_flight.expect("the entry");
    assert_eq!((entry.stage, entry.e, entry.m, entry.r0), (Stage::Used, begun.e, begun.m, Some(begun.r0)));
    assert_eq!(rig.key_status(0).expect("key 0").open, None);
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::NoOpenEntry);
    assert_eq!(code(rig.begin(2, &preferences(8, false))), Refusal::WrongFee);
    let signed = rig.sign(2, &preferences(9, true));
    assert_eq!(signed.e, begun.e + 1, "the next leaf");
    assert!(rig.trees[0].verifies(&signed.m, &signed.signature));
    // The same with an attestation open: whatever duty the entry is for.
    let mut rig = Rig::new(1);
    let (begun, c) = rig.open_as(0, &body(&[10, 11], 1));
    rig.admin_act_at(&set_fee(OTHER), 5).expect("set");
    assert_eq!(stage(&rig), Stage::Used);
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::NoOpenEntry);
    let signed = rig.sign(0, &body(&[10, 11], 1));
    assert_eq!(signed.e, begun.e + 1, "the same message again, at a new leaf");
    assert!(rig.trees[0].verifies(&signed.m, &signed.signature));
}

/// An open preference, a restart (the RAM gone), `SetFee`: the same answers.
#[test]
fn an_open_entry_is_used_up_after_a_restart_too() {
    let mut rig = Rig::new(1);
    let (begun, c) = rig.open_as(2, &preferences(8, false));
    let mut rig = rig.restart();
    rig.admin_act_at(&set_fee(OTHER), 5).expect("set");
    assert_eq!(stage(&rig), Stage::Used);
    assert_eq!(rig.key_status(0).expect("key 0").open, None);
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::NoOpenEntry);
    assert_eq!(code(rig.begin(2, &preferences(8, false))), Refusal::WrongFee);
    let signed = rig.sign(2, &preferences(9, true));
    assert_eq!(signed.e, begun.e + 1);
    assert!(rig.trees[0].verifies(&signed.m, &signed.signature));
}

/// `KEY_STATUS` shows the record's fee recipient with the time of the order that set it, or none.
#[test]
fn the_status_shows_the_fee_recipient_and_its_time() {
    let mut rig = Rig::new(1);
    assert_eq!(rig.key_status(0).expect("key 0").fee, Some(Fee { address: FEE, at: 1 }));
    rig.admin_act_at(&set_fee(OTHER), 7).expect("set");
    assert_eq!(rig.key_status(0).expect("key 0").fee, Some(Fee { address: OTHER, at: 7 }));
    let mut rig = Rig::with(1, |store| store.edit_record(0, |k| k.fee = None));
    assert_eq!(rig.key_status(0).expect("key 0").fee, None);
}

/// Signed at 5: taken. Then one signed at 5 and one at 4, with another address: `ActRefused`, nothing written. One
/// signed at 6 is taken.
#[test]
fn an_older_set_fee_changes_nothing() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let seq = rig.store.seq();
    rig.admin_act_at(&set_fee(OTHER), 5).expect("set");
    assert_eq!((fee_of(&rig), rig.store.seq()), ((Some(OTHER), 5), seq + 1));
    let before = rig.store.picture();
    assert_eq!(code(rig.admin_act_at(&set_fee(FEE), 5)), Refusal::ActRefused);
    // Since the start the board took one signed at 5, so an older one falls to the time rule (§5.1); after a restart
    // to the key's own `fee_at`.
    assert_eq!(code(rig.admin_act_at(&set_fee(FEE), 4)), Refusal::OldOrder);
    for at in [0, 4] {
        rig = rig.restart();
        assert_eq!(code(rig.admin_act_at(&set_fee(FEE), at)), Refusal::ActRefused);
    }
    assert_eq!((rig.store.picture(), rig.store.seq()), (before, seq + 1));
    rig.admin_act_at(&set_fee(FEE), 6).expect("set");
    assert_eq!(fee_of(&rig), (Some(FEE), 6));
}

/// An empty slot: `UnknownKey`. `s_in` wrong by one: `ActRefused`. `Retired` and `FrozenDamage`: `ActRefused`.
/// `Cold` and `FrozenAnomaly`: taken, and the phase stays.
#[test]
fn set_fee_is_refused() {
    let mut rig = Rig::with(2, |store| store.remove_key(1));
    rig.admin.accept(AUTH);
    let before = (rig.store.picture(), rig.store.seq());
    for key in [1, 7, K_MAX as KeyId] {
        assert_eq!(code(rig.admin_act_at(&Act::SetFee { key, s_in: S_IN, address: OTHER }, 5)), Refusal::UnknownKey);
    }
    for s_in in [S_IN - 1, S_IN + 1] {
        assert_eq!(code(rig.admin_act_at(&Act::SetFee { key: 0, s_in, address: OTHER }, 5)), Refusal::ActRefused, "s_in {s_in}");
    }
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    for (phase, taken) in [(Phase::Retired, false), (Phase::FrozenDamage, false), (Phase::Cold, true), (Phase::FrozenAnomaly, true)] {
        let mut rig = Rig::with(1, |store| store.edit_record(0, |k| k.phase = phase));
        let before = (rig.store.picture(), rig.store.seq());
        let answer = rig.admin_act_at(&set_fee(OTHER), 5);
        assert_eq!(answer.is_ok(), taken, "{phase:?}");
        let record = rig.store.record(0).expect("key 0");
        if taken {
            assert_eq!((record.fee, record.fee_at, record.phase), (Some(OTHER), 5, phase), "{phase:?}");
        } else {
            assert_eq!((record.fee, record.phase, (rig.store.picture(), rig.store.seq())), (Some(FEE), phase, before), "{phase:?}");
        }
    }
}

/// A pending anomaly is written by `SetFee`, at no token: the record counts it, nothing stays pending, and after a
/// refill the next Begin charges no token for it.
#[test]
fn a_pending_anomaly_survives_set_fee() {
    let mut rig = Rig::new(1);
    rig.spend(D - 1);
    let (begun, c) = rig.open(&body(&[10, 2000], 1));
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 0);
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::BadCounter);
    assert_eq!(rig.key_status(0).expect("key 0").anomalies, 1);
    assert_eq!(rig.store.record(0).expect("key 0").anomalies, 0, "pending, not written");
    rig.admin_act_at(&set_fee(OTHER), 5).expect("set");
    let record = rig.store.record(0).expect("key 0");
    assert_eq!((record.anomalies, record.fee, record.fee_at), (1, Some(OTHER), 5));
    assert_eq!(rig.key_status(0).expect("key 0").anomalies, 1, "nothing pending: the status counts the record's alone");
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 0, "no token");
    // One token back: the Begin takes it for itself alone; a gate that wrote the anomaly would need a second. The
    // preference pays the address just set.
    rig.tick.set(T0 + E_MIN / 3);
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 1);
    let Reply::Begun(preferences) = rig.begin(2, &preferences(2000, true)).expect("begun") else { panic!("not begun") };
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 0);
    assert_eq!(rig.key_status(0).expect("key 0").anomalies, 1);
    assert_eq!(rig.store.record(0).expect("key 0").anomalies, 1);
    let c = rig.grind(0, preferences.e, &preferences.m, &preferences.r0);
    assert!(matches!(rig.finish(0, preferences.e, &preferences.m, c), Ok(Reply::Signed { .. })));
    assert_eq!(rig.key_status(0).expect("key 0").anomalies, 1, "still one");
}

/// Three anomalies written, and the fourth pending: `SetFee` counts it, and the key is `FrozenAnomaly`.
#[test]
fn set_fee_freezes_a_key_whose_pending_anomaly_reaches_f() {
    let mut rig = Rig::new(1);
    // Each written anomaly costs a Begin and the anomaly's own token; one is left for the fourth Begin.
    rig.spend(D - 2 * (F - 1) - 1);
    for k in 0..F - 1 {
        let (begun, c) = rig.open(&body(&[10, 2000 + u64::from(k)], 1));
        assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::BadCounter);
    }
    let status = rig.key_status(0).expect("key 0");
    assert_eq!((status.anomalies, status.phase, status.tokens), (F - 1, Phase::Active as u8, 1));
    let (begun, c) = rig.open(&body(&[10, 2000 + u64::from(F - 1)], 1));
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::BadCounter);
    assert_eq!(rig.key_status(0).expect("key 0").phase, Phase::Active as u8);
    rig.admin_act_at(&set_fee(OTHER), 5).expect("set");
    let record = rig.store.record(0).expect("key 0");
    assert_eq!((record.anomalies, record.anomaly_base, record.phase, record.fee), (F, 0, Phase::FrozenAnomaly, Some(OTHER)));
    assert_eq!(rig.key_status(0).expect("key 0").anomalies, F, "written once, not twice");
    assert_eq!(code(rig.begin(2, &body(&[2000], 1))), Refusal::KeyFrozen);
}

/// The commit fails, nothing written: the refusal is the commit's, the anomaly stays pending, and the next gate
/// writes it once.
#[test]
fn a_failing_set_fee_commit_leaves_the_anomaly_pending() {
    let mut rig = Rig::new(1);
    rig.spend(D - 1);
    let (begun, c) = rig.open(&body(&[10, 2000], 1));
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::BadCounter);
    let before = (rig.store.picture(), rig.store.seq());
    rig.store.cut(1, CommitError::Flash, Cut::Unwritten);
    assert_eq!(code(rig.admin_act_at(&set_fee(OTHER), 5)), Refusal::CommitFailed);
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    assert_eq!(rig.key_status(0).expect("key 0").anomalies, 1, "the same pending as before");
    // One token back: the gate of the next request writes it, once, and the Finish signs with no token more.
    rig.tick.set(T0 + E_MIN / 3);
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 1);
    assert!(matches!(rig.finish(0, begun.e, &begun.m, c), Ok(Reply::Signed { .. })));
    assert_eq!((rig.key_status(0).expect("key 0").anomalies, rig.store.record(0).expect("key 0").anomalies), (1, 1));
    rig.tick.set(T0 + 10 * E_MIN);
    rig.sign(2, &body(&[2001], 1));
    assert_eq!(rig.store.record(0).expect("key 0").anomalies, 1, "still once");
}

/// The commit was written and the answer lost: after a restart the record has the address, and the same order again
/// under a new nonce is `ActRefused`.
#[test]
fn a_set_fee_whose_answer_was_lost_is_taken_once() {
    let mut rig = Rig::new(1);
    rig.store.cut(1, CommitError::Flash, Cut::Written);
    assert_eq!(code(rig.admin_act_at(&set_fee(OTHER), 5)), Refusal::CommitFailed);
    let mut rig = rig.restart();
    assert_eq!(fee_of(&rig), (Some(OTHER), 5));
    assert_eq!(code(rig.admin_act_at(&set_fee(OTHER), 5)), Refusal::ActRefused);
    assert_eq!(code(rig.admin_act_at(&set_fee(FEE), 5)), Refusal::ActRefused);
    assert_eq!(fee_of(&rig), (Some(OTHER), 5));
}

/// While the store is paced, `SetFee` is `Busy` before its nonce is dropped: the same bytes work after the wait.
#[test]
fn set_fee_while_paced_keeps_the_nonce() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let nonce = rig.nonce().expect("a nonce");
    let act = set_fee(OTHER);
    rig.store.set_pacing(1, 2000);
    assert_eq!(code(rig.admin_at(&nonce, &act, AUTH, 5)), Refusal::Busy);
    assert_eq!(code(rig.admin_at(&nonce, &act, AUTH, 5)), Refusal::Busy, "the nonce stays");
    assert_eq!(fee_of(&rig), (Some(FEE), 1));
    rig.store.set_pacing(1, 0);
    rig.admin_at(&nonce, &act, AUTH, 5).expect("the same bytes after the wait");
    assert_eq!(fee_of(&rig), (Some(OTHER), 5));
}

/// The import's fee, for the `test-image` feature only: the key starts with none, or with the address and the
/// time of the order that last set it, which may be this one.
#[cfg(feature = "test-image")]
mod import {
    use super::*;

    /// The import of tree 1 into `key`, with the fee `fee`; the slot's own VRF material.
    fn import(rig: &Rig, key: KeyId, fee: Option<Fee>) -> Act {
        Act::ImportTestKey {
            key,
            b: B,
            range: RANGE,
            pubkey: rig.trees[usize::from(key)].pubkey(),
            vrf_root: vrf_root(&vrf_seed(key)),
            seed: rig.trees[usize::from(key)].seed,
            vrf_seed: vrf_seed(key),
            network: NETWORK,
            path: rig.trees[usize::from(key)].path(0),
            ceiling: CEILING,
            fee,
            cold: false,
        }
    }

    #[test]
    fn the_import_takes_a_fee_recipient_or_none() {
        let mut rig = Rig::with(4, |store| (1..4).for_each(|k| store.remove_key(k)));
        rig.admin.accept(AUTH);
        // Without a fee: none, never set.
        rig.admin_act_at(&import(&rig, 1, None), 10).expect("imported");
        assert_eq!(rig.store.record(1), Some(KeyRecord::new(RANGE.lo)));
        assert_eq!(rig.key_status(1).expect("key 1").fee, None);
        // With one: the address, and the time of the order that last set it, this one or an older one.
        for (key, at) in [(2, 10), (3, 4)] {
            rig.admin_act_at(&import(&rig, key, Some(Fee { address: OTHER, at })), 10).expect("imported");
            assert_eq!(rig.store.record(key), Some(KeyRecord { fee: Some(OTHER), fee_at: at, ..KeyRecord::new(RANGE.lo) }));
            assert_eq!(rig.key_status(key).expect("a key").fee, Some(Fee { address: OTHER, at }));
        }
    }

    /// `at` 0, or one above the order's own signing time: `ActRefused`, before anything is sealed; the slot stays empty.
    #[test]
    fn an_import_whose_fee_time_is_0_or_later_than_the_order_is_refused() {
        let mut rig = Rig::with(2, |store| store.remove_key(1));
        rig.admin.accept(AUTH);
        let before = (rig.store.picture(), rig.store.seq());
        for at in [0, 11] {
            rig.events.clear();
            assert_eq!(code(rig.admin_act_at(&import(&rig, 1, Some(Fee { address: OTHER, at })), 10)), Refusal::ActRefused, "at {at}");
            assert_eq!((rig.store.picture(), rig.store.seq()), before);
            assert!(!rig.events.list().iter().any(|e| e.starts_with("seal ") || e == "param"), "before anything is sealed, at {at}");
        }
        assert_eq!(code(rig.key_status(1)), Refusal::UnknownKey);
    }
}
