//! `KEYS` (§5.1): the board's schedule with its hash, then one entry per tombstone in the board record's order:
//! a held key, a released one, a damaged one; on a frozen board; before provisioning.
mod common;

use common::*;
use solo_api::records::*;
use solo_api::seams::{BoardState, Freeze};
use solo_api::wire::{Act, KeyEntry, Keys, KEYS};
use solo_api::*;

const AUTH: &[u8] = b"authorized";

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

/// The reply: the schedule's entries, its hash, and the tombstones in the board record's order.
fn keys(rig: &mut Rig) -> Result<(Vec<ForkEntry>, [u8; 32], Vec<KeyEntry>), Refusal> {
    let bytes = rig.call(KEYS, &[])?;
    let reply = Keys::read(&bytes).ok_or(Refusal::BadFrame)?;
    Ok((forks(&reply.schedule), reply.schedule_hash, reply.iter().collect()))
}

/// The tombstone of key `k` of a rig: its hash, `s_in`, and the slot and phase given.
fn entry(rig: &Rig, k: u8, slot: Option<u8>, phase: Option<u8>) -> KeyEntry {
    KeyEntry { pubkey_hash: rig.key_hash(k), s_in: S_IN + u64::from(k), slot, phase }
}

/// The schedule's entries as `AddFork` left them, with the hash the next `AddFork` must carry; one entry per tombstone
/// in the board record's order: a held key with its slot and phase, a released one with neither, a damaged one with
/// the phase of `FrozenDamage`. Nothing is written.
#[test]
fn keys_shows_the_schedule_its_hash_and_every_tombstone() {
    let mut rig = Rig::with(3, |store| {
        store.edit_record(2, |r| r.phase = Phase::FrozenDamage);
        // The record's order isn't by slot: key 1's tombstone comes first.
        let mut board = store.board().expect("a board");
        (board.tombstones[0], board.tombstones[1]) = (board.tombstones[1], board.tombstones[0]);
        store.set_board(board);
    });
    rig.admin.accept(AUTH);
    let fork = ForkEntry { epoch: 50, version: [0, 0, 0, 2], slot_ms: 12_000, slots_per_epoch: 64, pq: false };
    rig.admin_act(&Act::AddFork { entry: fork, before: fork_hash(&[genesis()]) }).expect("added");
    rig.admin_act(&Act::Release { pubkey_hash: rig.key_hash(1), s_in: S_IN + 1 }).expect("released");
    let seq = rig.store.seq();
    let (entries, hash, tombstones) = keys(&mut rig).expect("KEYS answers");
    assert_eq!(entries, vec![genesis(), fork], "as AddFork left them");
    assert_eq!(hash, fork_hash(&[genesis(), fork]));
    assert_eq!(tombstones, vec![entry(&rig, 1, None, None), entry(&rig, 0, Some(0), Some(0)), entry(&rig, 2, Some(2), Some(Phase::FrozenDamage as u8))]);
    assert_eq!(rig.store.seq(), seq, "KEYS writes nothing");
    // The hash is the one the next AddFork must carry.
    let second = ForkEntry { epoch: 100, version: [0, 0, 0, 3], ..fork };
    let mut other = hash;
    other[0] ^= 1;
    let before = rig.store.picture();
    assert_eq!(code(rig.admin_act(&Act::AddFork { entry: second, before: other })), Refusal::ActRefused);
    assert_eq!(rig.store.picture(), before);
    rig.admin_act(&Act::AddFork { entry: second, before: hash }).expect("added");
    assert_eq!(keys(&mut rig).expect("KEYS answers").0, vec![genesis(), fork, second]);
}

/// A tombstone that names a slot the store has no record for shows the phase of `FrozenDamage`, never "in no slot".
#[test]
fn a_slot_without_a_record_shows_as_damaged() {
    let mut rig = Rig::with(2, |store| store.remove_record(0));
    let (_, _, tombstones) = keys(&mut rig).expect("KEYS answers");
    assert_eq!(tombstones, vec![entry(&rig, 0, Some(0), Some(Phase::FrozenDamage as u8)), entry(&rig, 1, Some(1), Some(0))]);
}

/// On a frozen board `KEYS` answers the same; without a board record it is `BoardFrozen`, before provisioning
/// `NotProvisioned`; a payload is `BadRequest`.
#[test]
fn keys_answers_on_a_frozen_board_and_not_before_provisioning() {
    let mut rig = Rig::new(2);
    let ready = keys(&mut rig).expect("KEYS answers");
    assert_eq!(rig.call(KEYS, &[0]).map(|_| ()), Err(Refusal::BadRequest), "a payload");
    rig.store.set_state(BoardState::Frozen(Freeze::Damage));
    let seq = rig.store.seq();
    assert_eq!(keys(&mut rig), Ok(ready));
    assert_eq!(rig.store.seq(), seq, "nothing written");
    let mut frozen = Rig::build(BoardState::Frozen(Freeze::Damage), 0, |_| ());
    assert_eq!(frozen.store.board(), None);
    assert_eq!(code(frozen.call(KEYS, &[])), Refusal::BoardFrozen, "no board record");
    let mut rig = Rig::unprovisioned();
    assert_eq!(code(rig.call(KEYS, &[])), Refusal::NotProvisioned);
}
