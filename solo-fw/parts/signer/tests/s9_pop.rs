//! The proof of possession: the order, `POP`, the refusals, the job in RAM.
mod common;

use common::*;
use solo_api::records::*;
use solo_api::seams::{CommitError, Duties};
use solo_api::wire::{Act, POP, SIGNED, WORKING};
use solo_api::*;
use solo_duty::IzarDuties;

const AUTH: &[u8] = b"authorized";

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

fn ready(keys: u8) -> Rig {
    let rig = Rig::with(keys, |store| {
        let mut board = store.board().expect("a board");
        board.schedule.entries[0].as_mut().expect("genesis").pq = false;
        store.set_board(board);
    });
    rig.admin.accept(AUTH);
    rig
}

fn ready_later_pq(keys: u8) -> Rig {
    let rig = Rig::with(keys, |store| {
        let mut board = store.board().expect("a board");
        board.schedule.entries[0].as_mut().expect("genesis").pq = false;
        board.schedule.entries[1] = Some(ForkEntry { epoch: 1, version: [0, 0, 0, 2], slot_ms: 12_000, slots_per_epoch: 32, pq: true });
        store.set_board(board);
    });
    rig.admin.accept(AUTH);
    rig
}

fn order(rig: &Rig, key: u8, bls: [u8; 48]) -> Act {
    let m = IzarDuties.pop_message(NETWORK.chain_id, &bls, &rig.trees[usize::from(key)].pubkey());
    let rec = rig.store.record(key).expect("a key");
    let history = &rec.occasional[..usize::from(rec.occasional_len)];
    let e = IzarDuties.occasional_leaf(&m, history).expect("a leaf");
    Act::Pop {
        key,
        s_in: S_IN + u64::from(key),
        chain_id: NETWORK.chain_id,
        bls,
        leaf: rig.trees[usize::from(key)].low_leaf(e),
        path: rig.trees[usize::from(key)].low_path(e),
    }
}

fn pop_until(rig: &mut Rig, key: u8) -> [u8; SIG_LEN] {
    for _ in 0..(Q / SLICE + 1) {
        let reply = rig.call(POP, &[key]).expect("POP");
        match reply.first().copied() {
            Some(SIGNED) => return reply[1..].try_into().expect("2264 bytes"),
            Some(WORKING) => {
                assert_eq!(reply.len(), 45);
            }
            other => panic!("POP {other:?}"),
        }
    }
    panic!("POP never signed");
}

fn nothing_written(before: (Picture, u64), rig: &Rig) {
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
}

fn snap(rig: &Rig) -> (Picture, u64) {
    (rig.store.picture(), rig.store.seq())
}


fn hist(rig: &Rig, key: u8) -> Vec<u32> {
    let rec = rig.store.record(key).expect("a key");
    rec.occasional[..usize::from(rec.occasional_len)].to_vec()
}

fn refused(rig: &mut Rig, act: &Act, want: Refusal) {
    let before = snap(rig);
    assert_eq!(code(rig.admin_act(act)), want);
    nothing_written(before, rig);
}

#[test]
fn a_pop_signature_is_the_least_c_and_verifies() {
    let mut rig = ready(1);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    let m = IzarDuties.pop_message(NETWORK.chain_id, &bls, &rig.trees[0].pubkey());
    let e = IzarDuties.occasional_leaf(&m, &[]).unwrap();
    rig.events.clear();
    rig.admin_act(&order(&rig, 0, bls)).expect("the order");
    let events = rig.order();
    let commit = events.iter().position(|e| e.starts_with("commit")).expect("a commit");
    let prf = events.iter().position(|e| e == "open Prf").expect("prf");
    assert!(commit < prf, "{events:?}");
    assert!(!events.iter().any(|e| e == "open Seed"), "the seed stays shut until POP finds c");
    let sig = pop_until(&mut rig, 0);
    assert!(rig.trees[0].verifies(&m, &sig));
    assert_eq!(u32::from_be_bytes(sig[..4].try_into().unwrap()), e);
    let r0 = rig.r0_of(0, &m, e);
    let c = rig.grind(0, e, &m, &r0);
    let mut want_r = r0;
    let mut carry = u64::from(c);
    for byte in want_r.iter_mut().rev() {
        let sum = u64::from(*byte) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(&sig[4..24], &want_r, "the least c");
    let again = pop_until(&mut rig, 0);
    assert_eq!(again, sig, "every later POP answers the same signature");
    assert_eq!(rig.events.count("open Seed"), 1);
}

#[test]
fn the_same_order_twice_takes_one_leaf() {
    let mut rig = ready(1);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.admin_act(&order(&rig, 0, bls)).expect("first");
    let after = (rig.store.record(0).unwrap().occasional_len, rig.store.seq());
    let mut again = order(&rig, 0, bls);
    if let Act::Pop { leaf, .. } = &mut again {
        leaf[0] ^= 1;
    }
    rig.admin_act(&again).expect("the same M, leaf and path not looked at");
    assert_eq!((rig.store.record(0).unwrap().occasional_len, rig.store.seq()), after);
}

#[test]
fn another_bls_while_searching_takes_a_second_leaf() {
    let mut rig = ready(1);
    let a = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.admin_act(&order(&rig, 0, a)).expect("first");
    let other = other_bls(&rig.trees[0].pubkey(), &hist(&rig, 0), a);
    let old_m = IzarDuties.pop_message(NETWORK.chain_id, &a, &rig.trees[0].pubkey());
    rig.admin_act(&order(&rig, 0, other)).expect("second");
    assert_eq!(rig.store.record(0).unwrap().occasional_len, 2);
    let new_m = IzarDuties.pop_message(NETWORK.chain_id, &other, &rig.trees[0].pubkey());
    let new_e = rig.store.record(0).unwrap().occasional[1];
    let reply = rig.call(POP, &[0]).expect("the new job");
    match reply.first().copied() {
        Some(WORKING) => {
            assert_eq!(reply.len(), 45);
            assert_eq!(u32::from_be_bytes(reply[1..5].try_into().unwrap()), new_e);
            assert_eq!(&reply[5..45], &new_m);
            assert_ne!(&reply[5..45], &old_m, "the old job is gone");
        }
        Some(SIGNED) => {
            let sig: [u8; SIG_LEN] = reply[1..].try_into().expect("2264 bytes");
            assert_eq!(u32::from_be_bytes(sig[..4].try_into().unwrap()), new_e);
            assert!(rig.trees[0].verifies(&new_m, &sig));
        }
        other => panic!("POP {other:?}"),
    }
    let sig = pop_until(&mut rig, 0);
    assert_eq!(u32::from_be_bytes(sig[..4].try_into().unwrap()), new_e);
    assert!(rig.trees[0].verifies(&new_m, &sig));
}

fn ready_phase(phase: Phase) -> Rig {
    let rig = Rig::with(1, |store| {
        let mut board = store.board().expect("a board");
        board.schedule.entries[0].as_mut().expect("genesis").pq = false;
        store.set_board(board);
        store.edit_record(0, |r| r.phase = phase);
    });
    rig.admin.accept(AUTH);
    rig
}

#[test]
fn every_refusal_of_the_order_writes_nothing() {
    let mut rig = ready(1);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    let good = order(&rig, 0, bls);

    let mut cold = ready_phase(Phase::Cold);
    let cold_act = order(&cold, 0, bls_in_block(&cold.trees[0].pubkey(), 1));
    refused(&mut cold, &cold_act, Refusal::KeyInactive);
    let mut frozen = ready_phase(Phase::FrozenAnomaly);
    let frozen_act = order(&frozen, 0, bls_in_block(&frozen.trees[0].pubkey(), 1));
    refused(&mut frozen, &frozen_act, Refusal::KeyFrozen);

    let mut bad_s = good;
    if let Act::Pop { s_in, .. } = &mut bad_s {
        *s_in ^= 1;
    }
    refused(&mut rig, &bad_s, Refusal::ActRefused);

    let mut recovered = Rig::with(1, |store| {
        let mut board = store.board().expect("a board");
        board.schedule.entries[0].as_mut().expect("genesis").pq = false;
        store.set_board(board);
        store.edit_record(0, |r| r.recovered = true);
    });
    recovered.admin.accept(AUTH);
    let rec_act = order(&recovered, 0, bls_in_block(&recovered.trees[0].pubkey(), 1));
    refused(&mut recovered, &rec_act, Refusal::ActRefused);
    let mut rec_path = rec_act;
    if let Act::Pop { leaf, .. } = &mut rec_path {
        leaf[0] ^= 1;
    }
    refused(&mut recovered, &rec_path, Refusal::ActRefused);

    let mut net = good;
    if let Act::Pop { chain_id, .. } = &mut net {
        *chain_id = 99;
    }
    refused(&mut rig, &net, Refusal::WrongNetwork);

    let mut path = good;
    if let Act::Pop { leaf, .. } = &mut path {
        leaf[0] ^= 1;
    }
    refused(&mut rig, &path, Refusal::WrongPath);

    let mut after = Rig::new(1);
    after.admin.accept(AUTH);
    let act = order(&after, 0, bls_in_block(&after.trees[0].pubkey(), 1));
    refused(&mut after, &act, Refusal::ActRefused);
}

#[test]
fn no_token_and_a_fifth_order_write_nothing() {
    let mut rig = ready_later_pq(1);
    rig.spend(D);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    let act = order(&rig, 0, bls);
    refused(&mut rig, &act, Refusal::NoToken);

    let mut rig = ready(1);
    let mut last = [0u8; 48];
    for _ in 0..4 {
        last = other_bls(&rig.trees[0].pubkey(), &hist(&rig, 0), last);
        rig.admin_act(&order(&rig, 0, last)).expect("a try");
    }
    assert_eq!(rig.store.record(0).unwrap().occasional_len, 4);
    let fifth = Act::Pop {
        key: 0,
        s_in: S_IN,
        chain_id: NETWORK.chain_id,
        bls: other_bls(&rig.trees[0].pubkey(), &hist(&rig, 0), last),
        leaf: [0; 20],
        path: [[0; 20]; 32],
    };
    refused(&mut rig, &fifth, Refusal::LeavesUsedUp);
}

#[test]
fn a_duty_on_another_key_between_pops_leaves_the_job() {
    let mut rig = ready_later_pq(2);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.admin_act(&order(&rig, 0, bls)).expect("the order");
    let first = rig.call(POP, &[0]).expect("searching");
    assert_eq!(first[0], WORKING);
    rig.sign_key(1, 0, &body(&[32, 33], 1));
    let sig = pop_until(&mut rig, 0);
    let m = IzarDuties.pop_message(NETWORK.chain_id, &bls, &rig.trees[0].pubkey());
    assert!(rig.trees[0].verifies(&m, &sig));
}

#[test]
fn pop_for_another_key_leaves_the_job() {
    let mut rig = ready(2);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.admin_act(&order(&rig, 0, bls)).expect("the order");
    assert_eq!(code(rig.call(POP, &[1])), Refusal::NoOpenEntry);
    pop_until(&mut rig, 0);
}

#[test]
fn release_while_searching_and_after_it_finished() {
    let mut rig = ready(1);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.admin_act(&order(&rig, 0, bls)).expect("the order");
    rig.admin_act(&Act::Release { pubkey_hash: rig.key_hash(0), s_in: S_IN }).expect("released");
    assert_eq!(code(rig.call(POP, &[0])), Refusal::UnknownKey);

    let mut rig = ready(1);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.admin_act(&order(&rig, 0, bls)).expect("the order");
    pop_until(&mut rig, 0);
    rig.admin_act(&Act::Release { pubkey_hash: rig.key_hash(0), s_in: S_IN }).expect("released");
    assert_eq!(code(rig.call(POP, &[0])), Refusal::UnknownKey);
}

#[test]
fn a_failed_commit_leaves_the_old_finished_signature() {
    let mut rig = ready(1);
    let a = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.admin_act(&order(&rig, 0, a)).expect("first");
    let sig = pop_until(&mut rig, 0);
    let other = other_bls(&rig.trees[0].pubkey(), &hist(&rig, 0), a);
    rig.store.cut(1, CommitError::Flash, Cut::Unwritten);
    let act = order(&rig, 0, other);
    refused(&mut rig, &act, Refusal::CommitFailed);
    assert_eq!(pop_until(&mut rig, 0), sig);
}

#[test]
fn an_order_after_the_fork_while_searching_opens_no_seed() {
    let mut rig = ready(1);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.admin_act(&order(&rig, 0, bls)).expect("the order");
    let entry = ForkEntry { epoch: 1, version: [0, 0, 0, 2], slot_ms: 12_000, slots_per_epoch: 32, pq: true };
    let before = fork_hash(&forks(&rig.store.board().expect("a board").schedule));
    rig.admin_act(&Act::AddFork { entry, before }).expect("pq");
    rig.events.clear();
    let other = other_bls(&rig.trees[0].pubkey(), &hist(&rig, 0), bls);
    assert_eq!(code(rig.admin_act_at(&order(&rig, 0, other), 384)), Refusal::ActRefused);
    assert_eq!(code(rig.call(POP, &[0])), Refusal::ActRefused);
    assert_eq!(rig.events.count("open Seed"), 0);
}

#[test]
fn a_failed_wipe_after_the_fork_drops_the_job() {
    let mut rig = ready(1);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.admin_act(&order(&rig, 0, bls)).expect("the order");
    let entry = ForkEntry { epoch: 1, version: [0, 0, 0, 2], slot_ms: 12_000, slots_per_epoch: 32, pq: true };
    let before = fork_hash(&forks(&rig.store.board().expect("a board").schedule));
    rig.admin_act(&Act::AddFork { entry, before }).expect("pq");
    rig.store.cut(1, CommitError::Flash, Cut::Unwritten);
    assert_eq!(code(rig.admin_act_at(&Act::Wipe { next_admin: [0xEE; 32] }, 400)), Refusal::CommitFailed);
    rig.events.clear();
    assert_eq!(code(rig.call(POP, &[0])), Refusal::NoOpenEntry);
    assert_eq!(rig.events.count("open Seed"), 0);
}

#[test]
fn a_begin_on_the_same_key_ends_the_job() {
    let mut rig = ready_later_pq(1);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 2);
    rig.admin_act(&order(&rig, 0, bls)).expect("the order");
    rig.begin_key(0, 0, &body(&[32, 33], 1)).expect("begun");
    rig.events.clear();
    assert_eq!(code(rig.call(POP, &[0])), Refusal::NoOpenEntry);
    assert_eq!(rig.events.count("open Seed"), 0);
    rig.admin_act(&order(&rig, 0, bls)).expect("the same order takes a second leaf");
    assert_eq!(rig.store.record(0).unwrap().occasional_len, 2);
}

#[test]
fn the_same_order_after_a_begin_without_a_pop_takes_a_second_leaf() {
    let mut rig = ready_later_pq(1);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 2);
    rig.admin_act(&order(&rig, 0, bls)).expect("the order");
    rig.begin_key(0, 0, &body(&[32, 33], 1)).expect("begun");
    rig.admin_act(&order(&rig, 0, bls)).expect("the same order without a POP takes a second leaf");
    assert_eq!(rig.store.record(0).unwrap().occasional_len, 2);
}

#[test]
fn an_order_one_second_before_the_fork_start_is_accepted() {
    let mut rig = ready_later_pq(1);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.admin_act_at(&order(&rig, 0, bls), 383).expect("one second before the start");
}

#[test]
fn a_frozen_key_with_a_job_opens_no_seed() {
    let mut rig = ready_later_pq(1);
    for k in 0..F - 1 {
        let (begun, c) = rig.open(&body(&[10, 2000 + u64::from(k)], 1));
        assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::BadCounter);
    }
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.admin_act(&order(&rig, 0, bls)).expect("the order");
    let (begun, c) = rig.open(&body(&[10, 2000 + u64::from(F - 1)], 1));
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::BadCounter);
    assert_eq!(rig.store.record(0).unwrap().phase, Phase::FrozenAnomaly);
    rig.events.clear();
    assert_eq!(code(rig.call(POP, &[0])), Refusal::KeyFrozen);
    assert_eq!(rig.events.count("open Seed"), 0);
}

#[test]
fn no_c_below_q_drops_the_job_without_an_anomaly() {
    let mut rig = ready(1);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.admin_act(&order(&rig, 0, bls)).expect("the order");
    rig.lean.set_fault(Fault::NoDigits);
    let mut last = Ok(Vec::new());
    for _ in 0..(Q / SLICE + 1) {
        last = rig.call(POP, &[0]);
        if last.is_err() {
            break;
        }
        assert_eq!(last.as_ref().unwrap()[0], WORKING);
    }
    assert_eq!(code(last), Refusal::SelfCheckFailed);
    assert_eq!(rig.key_status(0).unwrap().anomalies, 0);
    assert_eq!(code(rig.call(POP, &[0])), Refusal::NoOpenEntry);
}

#[test]
fn a_failed_self_check_in_pop_counts_an_anomaly_and_drops_the_job() {
    let mut rig = ready(1);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.admin_act(&order(&rig, 0, bls)).expect("the order");
    rig.lean.set_fault(Fault::DigitsAgain);
    let mut last = Ok(Vec::new());
    for _ in 0..(Q / SLICE + 1) {
        last = rig.call(POP, &[0]);
        if last.as_ref().ok().and_then(|r| r.first().copied()) != Some(WORKING) {
            break;
        }
    }
    assert_eq!(code(last), Refusal::SelfCheckFailed);
    assert_eq!(rig.key_status(0).unwrap().anomalies, 1);
    assert_eq!(code(rig.call(POP, &[0])), Refusal::NoOpenEntry);
}

#[test]
fn an_r0_that_differs_on_its_two_paths_counts_an_anomaly_and_leaves_no_job() {
    let mut rig = ready(1);
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    rig.lean.set_fault(Fault::R0None);
    assert_eq!(code(rig.admin_act(&order(&rig, 0, bls))), Refusal::SelfCheckFailed);
    assert_eq!(rig.store.record(0).unwrap().occasional_len, 1);
    assert_eq!(rig.key_status(0).unwrap().anomalies, 1);
    assert_eq!(code(rig.call(POP, &[0])), Refusal::NoOpenEntry);
}

/// A PoP order over an open envelope, then the envelope over the finished proof: each ends the other's entry and leaves
/// what the other wrote. The block keeps its one envelope, the history its leaf, and no duty leaf is taken by the order.
#[test]
fn an_order_and_an_envelope_end_each_others_entry_and_keep_each_others_record() {
    const BLOCK: u8 = 1;
    const ENVELOPE: u8 = 4;
    let mut rig = ready_later_pq(1);
    let block = rig.sign(BLOCK, &body(&[320], 1));
    let (begun, c) = rig.open_as(ENVELOPE, &envelope_body(320, 1, 1, false));
    let bls = bls_in_block(&rig.trees[0].pubkey(), 1);
    let before = rig.store.record(0).unwrap();
    rig.admin_act(&order(&rig, 0, bls)).expect("the order");
    let after = rig.store.record(0).unwrap();
    assert_eq!((after.last_m, after.next_leaf, after.marks), (before.last_m, before.next_leaf, before.marks));
    assert_eq!((after.last_m[1], after.last_m[4]), (Some(block.m), Some(begun.m)));
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::NoOpenEntry, "the envelope's entry is gone");
    let written = snap(&rig);
    assert_eq!(code(rig.begin(ENVELOPE, &envelope_body(320, 1, 2, false))), Refusal::WrongBlock, "another envelope");
    nothing_written(written, &rig);
    let m = after.in_flight.unwrap().m;
    let proof = pop_until(&mut rig, 0);
    assert!(rig.trees[0].verifies(&m, &proof));
    // The same envelope, at a leaf of its own; the proof's entry and its answer are gone, its leaf stays used.
    let signed = rig.sign(ENVELOPE, &envelope_body(320, 1, 1, false));
    assert_eq!((signed.m, signed.e), (begun.m, begun.e + 1));
    assert_eq!(code(rig.call(POP, &[0])), Refusal::NoOpenEntry);
    // A new block empties the envelope's place and nothing of the history.
    rig.sign(BLOCK, &body(&[321], 2));
    let last = rig.store.record(0).unwrap();
    assert_eq!((last.last_m[4], last.occasional, last.occasional_len), (None, after.occasional, 1));
}
