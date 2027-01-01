//! Admin: each act done and refused; nonces; authorizations; the board id; a wipe on a frozen board; the admin
//! a wipe named. The acts that import through ADMIN are for the `test-image` feature (s9_import.rs).
mod common;

use common::*;
use solo_api::records::*;
use solo_api::seams::{BoardState, CommitError, Freeze};
use solo_api::wire::{Act, Extension, ADMIN};
use solo_api::*;

const BOARD: [u8; 32] = [7; 32];
const KEY: [u8; 32] = [9; 32];
const AUTH: &[u8] = b"authorized";

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

fn provision(admin_hash: [u8; 32]) -> Act {
    Act::Provision { board_id: BOARD, admin_hash, genesis: genesis() }
}

#[test]
fn provision_is_done_and_refused() {
    let mut rig = Rig::unprovisioned();
    rig.admin.accept(AUTH);
    // A new board has no identity record: the board id of the envelope is all zero.
    assert_eq!(rig.store.identity(), None);
    rig.admin_act(&provision(KEY)).expect("provisioned");
    let store = rig.store.picture();
    assert_eq!((store.state, store.records.identity.map(|i| (i.board_id, i.admin_hash))), (BoardState::Ready, Some((BOARD, KEY))));
    let board = store.records.board.expect("a board");
    assert_eq!((board.ceilings, board.schedule.entries[0]), ([0; K_MAX], Some(genesis())));
    assert!(board.schedule.entries[1..].iter().all(Option::is_none));
    assert_eq!(rig.admin.calls()[0], (KEY, rig.admin.calls()[0].1.clone(), AUTH.to_vec()));
    // Refused: on a provisioned board; a genesis that isn't at epoch 0; on a frozen board.
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let before = rig.store.picture();
    assert_eq!(code(rig.admin_act(&provision(KEY))), Refusal::ActRefused);
    assert_eq!(code(rig.admin_act(&Act::Provision { board_id: BOARD, admin_hash: KEY, genesis: ForkEntry { epoch: 1, ..genesis() } })), Refusal::ActRefused);
    assert_eq!(rig.store.picture(), before);
    rig.store.set_state(BoardState::Frozen(Freeze::CounterLost));
    assert_eq!(code(rig.admin_act(&provision(KEY))), Refusal::BoardFrozen);
    rig.store.set_state(BoardState::Factory);
    assert_eq!(code(rig.admin_act(&provision(KEY))), Refusal::BoardFrozen);
    // The store's word: `RetryLater` is `Busy`, `Value` is `ActRefused`.
    let mut rig = Rig::unprovisioned();
    rig.admin.accept(AUTH);
    rig.store.cut(1, CommitError::RetryLater, Cut::Unwritten);
    assert_eq!(code(rig.admin_act(&provision(KEY))), Refusal::Busy);
    assert_eq!(rig.store.picture().state, BoardState::AwaitProvisioning);
    rig.store.cut(1, CommitError::Value, Cut::Unwritten);
    assert_eq!(code(rig.admin_act(&provision(KEY))), Refusal::ActRefused);
    rig.admin_act(&provision(KEY)).expect("provisioned");
}

/// An `Extend` of key 0 alone.
fn extend(epoch: u64) -> Act {
    extend_all(&[(0, epoch)])
}

fn extend_all(list: &[(usize, u64)]) -> Act {
    let mut entries = [None; K_MAX];
    list.iter().for_each(|(key, epoch)| entries[*key] = Some(Extension { s_in: S_IN + *key as u64, epoch: *epoch }));
    Act::Extend { entries }
}

#[test]
fn extend_is_done_and_refused() {
    let rig = |third: Phase| {
        let rig = Rig::with(4, |store| {
            store.edit_record(2, |k| k.phase = Phase::FrozenAnomaly);
            store.edit_record(3, |k| k.phase = third);
        });
        rig.admin.accept(AUTH);
        rig
    };
    // One bad entry and the whole order is refused. A key that signs nothing here gets no ceiling.
    for third in [Phase::Cold, Phase::FrozenDamage, Phase::Retired] {
        let mut rig = rig(third);
        let before = (rig.store.picture(), rig.store.seq());
        assert_eq!(code(rig.admin_act(&extend_all(&[(0, CEILING + 1), (3, CEILING + 1)]))), Refusal::ActRefused, "{third:?}");
        assert_eq!((rig.store.picture(), rig.store.seq()), before);
    }
    // A ceiling that falls, a slot without a key.
    let mut rig = rig(Phase::Active);
    let before = (rig.store.picture(), rig.store.seq());
    for bad in [(1, CEILING - 1), (1, 0), (4, CEILING + 1)] {
        assert_eq!(code(rig.admin_act(&extend_all(&[(0, CEILING + 1), bad]))), Refusal::ActRefused, "{bad:?}");
    }
    // An order signed for another stay in the slot.
    for s_in in [0, S_IN, S_IN + 2] {
        let mut entries = [None; K_MAX];
        entries[1] = Some(Extension { s_in, epoch: CEILING + 1 });
        assert_eq!(code(rig.admin_act(&Act::Extend { entries })), Refusal::ActRefused, "s_in {s_in}");
    }
    // An empty slot has `s_in` 0, and naming that doesn't help.
    let mut entries = [None; K_MAX];
    entries[4] = Some(Extension { s_in: 0, epoch: CEILING + 1 });
    assert_eq!(code(rig.admin_act(&Act::Extend { entries })), Refusal::ActRefused);
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    // One order, one commit; what it doesn't name stays; a ceiling may stay as it is.
    rig.admin_act(&extend_all(&[(0, CEILING + 1), (2, CEILING + 2), (3, CEILING)])).expect("extended");
    let ceilings = rig.store.board().expect("a board").ceilings;
    assert_eq!(ceilings[..5], [CEILING + 1, CEILING, CEILING + 2, CEILING, CEILING]);
    assert_eq!(rig.store.seq(), before.1 + 1);
    // The authorization is checked before each act, the refused ones too.
    assert_eq!(rig.admin.calls().len(), 8);
}

#[test]
fn forks_are_added_and_refused() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let second = ForkEntry { epoch: 500, version: [0, 0, 0, 2], slot_ms: 12_000, slots_per_epoch: 32, pq: false };
    // The hash of the board's entries, which each `AddFork` carries (§5.1).
    let before = |rig: &Rig| fork_hash(&forks(&rig.store.board().expect("a board").schedule));
    let picture = rig.store.picture();
    // An entry that isn't a legal step: an epoch at or below the last one's; too short; a second pq entry.
    for entry in [ForkEntry { epoch: 0, ..second }, ForkEntry { slot_ms: 1, ..second }, ForkEntry { pq: true, ..second }] {
        let refused = rig.admin_act(&Act::AddFork { entry, before: before(&rig) });
        assert_eq!(code(refused), Refusal::ActRefused, "{entry:?}");
    }
    assert_eq!(rig.store.picture(), picture);
    // Done: appended; never changed again.
    rig.admin_act(&Act::AddFork { entry: second, before: before(&rig) }).expect("added");
    assert_eq!(rig.store.board().expect("a board").schedule.entries[1], Some(second));
    // An entry whose epoch falls below the one before it.
    let hash = before(&rig);
    assert_eq!(code(rig.admin_act(&Act::AddFork { entry: ForkEntry { epoch: 400, version: [0, 0, 0, 3], ..second }, before: hash })), Refusal::ActRefused);
    rig.admin_act(&Act::AddFork { entry: ForkEntry { epoch: 600, version: [0, 0, 0, 3], ..second }, before: hash }).expect("added");
    assert_eq!(rig.store.board().expect("a board").schedule.entries[2].map(|e| e.epoch), Some(600));
    assert_eq!(rig.store.seq(), 2);
    // Sixteen entries are the most: thirteen more fit, the next doesn't.
    for k in 0..13 {
        let entry = ForkEntry { epoch: 601 + k, version: [0, 0, 0, 4 + k as u8], ..second };
        let added = rig.admin_act(&Act::AddFork { entry, before: before(&rig) });
        added.expect("added");
    }
    assert!(rig.store.board().expect("a board").schedule.entries.iter().all(Option::is_some));
    let full = rig.store.picture();
    let entry = ForkEntry { epoch: 700, version: [0, 0, 0, 17], ..second };
    assert_eq!(code(rig.admin_act(&Act::AddFork { entry, before: before(&rig) })), Refusal::ActRefused);
    assert_eq!(rig.store.picture(), full);
}

#[test]
fn unfreeze_is_refused_when_the_key_is_active_or_unknown() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let before = rig.store.picture();
    assert_eq!(code(rig.admin_act(&Act::Unfreeze { key: 0 })), Refusal::ActRefused);
    assert_eq!(code(rig.admin_act(&Act::Unfreeze { key: 5 })), Refusal::UnknownKey);
    assert_eq!(rig.store.picture(), before);
}

#[test]
fn wipe_is_done_and_refused() {
    // On a ready board: nothing is left, in the store or in the RAM.
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    rig.sign(0, &body(&[10, 11], 1));
    let old_nonce = rig.nonce().expect("a nonce");
    rig.admin_act(&Act::Wipe { next_admin: [0xEE; 32] }).expect("wiped");
    // The nonces are gone with the rest of the RAM.
    assert_eq!(code(rig.admin_on(&old_nonce, &[0; 32], &Act::Wipe { next_admin: [0; 32] }, AUTH)), Refusal::BadNonce);
    let store = rig.store.picture();
    assert_eq!((store.state, store.records.next_admin), (BoardState::AwaitProvisioning, Some([0xEE; 32])));
    assert!(store.records.board.is_none() && store.records.items.iter().all(Option::is_none));
    assert_eq!(code(rig.key_status(0)), Refusal::UnknownKey);
    // Refused: a board that awaits provisioning has nothing to wipe; a bad payload; other acts there.
    assert_eq!(code(rig.admin_act(&Act::Wipe { next_admin: [0; 32] })), Refusal::NotProvisioned);
    let nonce = rig.nonce().expect("a nonce");
    assert_eq!(code(rig.admin_on(&nonce, &[0; 32], &extend(1), AUTH)), Refusal::NotProvisioned);
    assert_eq!(code(rig.call(ADMIN, &[1, 0])), Refusal::BadRequest);
    // On a frozen board: the one act that runs.
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    rig.store.set_state(BoardState::Frozen(Freeze::Heads));
    assert_eq!(code(rig.admin_act(&extend(1))), Refusal::BoardFrozen);
    assert_eq!(code(rig.admin_act(&provision(KEY))), Refusal::BoardFrozen);
    rig.admin_act(&Act::Wipe { next_admin: [0xEE; 32] }).expect("wiped");
    assert_eq!(rig.store.picture().state, BoardState::AwaitProvisioning);
}

#[test]
fn nonces() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    // A nonce is used once.
    let first = rig.nonce().expect("a nonce");
    rig.admin(&first, &extend(CEILING + 1), AUTH).expect("the ceiling is set");
    assert_eq!(code(rig.admin(&first, &extend(CEILING + 2), AUTH)), Refusal::BadNonce);
    // The 33rd drops the first; the second stays.
    let nonces: Vec<[u8; 32]> = (0..33).map(|_| rig.nonce().expect("a nonce")).collect();
    assert_eq!(nonces.iter().collect::<std::collections::BTreeSet<_>>().len(), 33, "all different");
    let act = extend(CEILING + 2);
    assert_eq!(code(rig.admin(&nonces[0], &act, AUTH)), Refusal::BadNonce);
    rig.admin(&nonces[1], &act, AUTH).expect("the second nonce still there");
    // A nonce from before a restart.
    let before = rig.nonce().expect("a nonce");
    let mut rig = rig.restart();
    assert_eq!(code(rig.admin(&before, &extend(CEILING + 3), AUTH)), Refusal::BadNonce);
    // Nonce works on a frozen board and writes nothing; a failing source is `Busy`.
    rig.store.set_state(BoardState::Frozen(Freeze::Heads));
    let (seq, frozen) = (rig.store.seq(), rig.nonce().expect("a nonce"));
    assert_eq!(rig.store.seq(), seq);
    rig.entropy.fail_next();
    assert_eq!(code(rig.nonce()), Refusal::Busy);
    assert_eq!(code(rig.call(wire::NONCE, &[0])), Refusal::BadRequest);
    rig.admin(&frozen, &Act::Wipe { next_admin: [0; 32] }, AUTH).expect("wiped");
}

/// §5.1, the time rule: an order withheld until a later one was taken is refused, and its nonce stays.
#[test]
fn an_order_older_than_the_last_one_taken() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let withheld = rig.nonce().expect("a nonce");
    let extend_at = |rig: &mut Rig, epoch: u64, at: u64| rig.admin_act_at(&extend(epoch), at);
    // Nothing that leaves the nonce moves the time: a bad authorization, a wait of the store.
    assert_eq!(code(rig.admin_at(&withheld, &extend(CEILING + 1), b"bad", u64::MAX)), Refusal::BadAuthorization);
    rig.store.set_pacing(1, 1000);
    assert_eq!(code(rig.admin_at(&withheld, &extend(CEILING + 1), AUTH, 1000)), Refusal::Busy);
    rig.store.set_pacing(0, 0);
    assert_eq!(rig.signer.last_order(), 0);
    extend_at(&mut rig, CEILING + 1, 10).expect("extended");
    let before = (rig.store.picture(), rig.store.seq());
    assert_eq!(code(rig.admin_at(&withheld, &extend(CEILING + 2), AUTH, 9)), Refusal::OldOrder);
    assert_eq!((rig.store.picture(), rig.store.seq()), before);
    // The authorization is checked first: a bad one learns nothing of the time.
    assert_eq!(code(rig.admin_at(&withheld, &extend(CEILING + 2), b"bad", 9)), Refusal::BadAuthorization);
    // Signed again over the same nonce; an equal time passes.
    rig.admin_at(&withheld, &extend(CEILING + 2), AUTH, 10).expect("the nonce was still there");
    // The time goes with the nonce, also when the act is refused or its commit fails.
    assert_eq!(code(extend_at(&mut rig, CEILING, 20)), Refusal::ActRefused);
    assert_eq!(code(extend_at(&mut rig, CEILING + 3, 19)), Refusal::OldOrder);
    rig.store.cut(1, CommitError::Flash, Cut::Unwritten);
    assert_eq!(code(extend_at(&mut rig, CEILING + 3, 30)), Refusal::CommitFailed);
    assert_eq!(code(extend_at(&mut rig, CEILING + 3, 29)), Refusal::OldOrder);
    // A restart and a wipe empty it, together with the nonces.
    let kept = rig.nonce().expect("a nonce");
    let mut rig = rig.restart();
    assert_eq!(code(rig.admin_at(&kept, &extend(CEILING + 3), AUTH, 40)), Refusal::BadNonce);
    extend_at(&mut rig, CEILING + 3, 5).expect("extended");
    // A wipe that fails empties both too.
    let kept = rig.nonce().expect("a nonce");
    rig.store.cut(1, CommitError::Flash, Cut::Unwritten);
    assert_eq!(code(rig.admin_act_at(&Act::Wipe { next_admin: KEY }, 60)), Refusal::CommitFailed);
    assert_eq!((code(rig.admin_at(&kept, &extend(CEILING + 4), AUTH, 70)), rig.signer.last_order()), (Refusal::BadNonce, 0));
    rig.admin_act_at(&Act::Wipe { next_admin: KEY }, 50).expect("wiped");
    rig.admin_act_at(&provision(KEY), 1).expect("provisioned");
}

#[test]
fn the_authorization_the_board_id_and_the_named_admin() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let act = extend(CEILING + 1);
    // A bad authorization doesn't use up the nonce, and the identity's admin hash is what is checked.
    let nonce = rig.nonce().expect("a nonce");
    let before = rig.store.picture();
    assert_eq!(code(rig.admin(&nonce, &act, b"bad")), Refusal::BadAuthorization);
    assert_eq!(rig.store.picture(), before);
    assert_eq!(Some(rig.admin.calls()[0].0), rig.store.identity().map(|i| i.admin_hash));
    rig.admin(&nonce, &act, AUTH).expect("the nonce is still good");
    // Another board id than the identity's: the nonce stays.
    let nonce = rig.nonce().expect("a nonce");
    assert_eq!(code(rig.admin_on(&nonce, &[1; 32], &act, AUTH)), Refusal::BadAuthorization);
    // Refused before the checker: still the two calls of before.
    assert_eq!(rig.admin.calls().len(), 2);
    rig.admin(&nonce, &extend(CEILING + 2), AUTH).expect("still good");
    // A wipe names the admin who may provision next: another one is refused before the checker sees anything.
    rig.admin_act(&Act::Wipe { next_admin: [0xEE; 32] }).expect("wiped");
    assert_eq!(rig.store.next_admin(), Some([0xEE; 32]));
    let nonce = rig.nonce().expect("a nonce");
    assert_eq!(code(rig.admin(&nonce, &provision(KEY), AUTH)), Refusal::BadAuthorization);
    // Four so far (the bad one, two ceilings, the wipe): refused before the checker.
    assert_eq!(rig.admin.calls().len(), 4);
    // The named one provisions; the envelope carries an all-zero board id, not the new one, nor the old one, which still reads.
    let nonce = rig.nonce().expect("a nonce");
    let old = rig.store.identity().expect("the old identity still reads");
    assert_eq!(code(rig.admin_on(&nonce, &old.board_id, &provision([0xEE; 32]), AUTH)), Refusal::BadAuthorization);
    assert_eq!(code(rig.admin_on(&nonce, &BOARD, &provision([0xEE; 32]), AUTH)), Refusal::BadAuthorization);
    rig.admin(&nonce, &provision([0xEE; 32]), AUTH).expect("provisioned by the named admin");
    assert_eq!(rig.store.identity().map(|i| i.admin_hash), Some([0xEE; 32]));
    assert_eq!(rig.store.next_admin(), None);
    assert_eq!(rig.admin.calls()[4].0, [0xEE; 32]);
    // On a fresh board nobody is named.
    assert_eq!(Rig::unprovisioned().store.next_admin(), None);
}
