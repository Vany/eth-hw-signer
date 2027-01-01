//! The fork schedule on the board (§5.1): an `AddFork` is taken only with the hash of the entries the board has;
//! a version the schedule has, an epoch that doesn't rise and the epoch `u64::MAX` are refused. A refusal changes
//! nothing.
mod common;

use common::*;
use solo_api::records::*;
use solo_api::wire::Act;
use solo_api::*;

const AUTH: &[u8] = b"authorized";

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

fn first() -> ForkEntry {
    ForkEntry { epoch: 50, version: [0, 0, 0, 2], slot_ms: 12_000, slots_per_epoch: 64, pq: false }
}

fn second() -> ForkEntry {
    ForkEntry { epoch: 100, version: [0, 0, 0, 3], slot_ms: 12_000, slots_per_epoch: 32, pq: false }
}

/// The board's entries, and the hash the next `AddFork` must carry.
fn held(rig: &Rig) -> (Vec<ForkEntry>, [u8; 32]) {
    let entries = forks(&rig.store.board().expect("a board").schedule);
    (entries.clone(), fork_hash(&entries))
}

/// A second fork sent to a board that lacks the first is refused by its `before`; after the first it is taken.
#[test]
fn a_fork_is_taken_only_with_the_hash_of_the_boards_entries() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    let (entries, hash) = held(&rig);
    assert_eq!((entries, hash), (vec![genesis()], fork_hash(&[genesis()])));
    let picture = rig.store.picture();
    assert_eq!(code(rig.admin_act(&Act::AddFork { entry: second(), before: fork_hash(&[genesis(), first()]) })), Refusal::ActRefused);
    assert_eq!(rig.store.picture(), picture, "a board that lacks the first fork doesn't take the second");
    rig.admin_act(&Act::AddFork { entry: first(), before: hash }).expect("added");
    let (entries, hash) = held(&rig);
    assert_eq!((entries, hash), (vec![genesis(), first()], fork_hash(&[genesis(), first()])));
    rig.admin_act(&Act::AddFork { entry: second(), before: hash }).expect("added");
    let (entries, hash) = held(&rig);
    assert_eq!((entries, hash), (vec![genesis(), first(), second()], fork_hash(&[genesis(), first(), second()])));
    assert_eq!(rig.store.seq(), 2);
}

/// Each refused entry is wrong in one thing only: the hash with one bit changed, a version the schedule has, an epoch
/// equal to or below the last entry's, the epoch `u64::MAX`; and the present refusals, too short and a second `pq`,
/// with the new field. Except where `before` is the fault it carries the board's hash; except where the version is,
/// a new one.
#[test]
fn a_fork_with_a_wrong_before_version_or_epoch_is_refused() {
    let mut rig = Rig::new(1);
    rig.admin.accept(AUTH);
    rig.admin_act(&Act::AddFork { entry: first(), before: fork_hash(&[genesis()]) }).expect("added");
    let (_, hash) = held(&rig);
    let mut other_hash = hash;
    other_hash[31] ^= 1;
    let legal = ForkEntry { epoch: 101, version: [0, 0, 0, 4], slot_ms: 12_000, slots_per_epoch: 32, pq: false };
    let refused: [(ForkEntry, [u8; 32], &str); 8] = [
        (legal, other_hash, "before with one bit changed"),
        (ForkEntry { version: first().version, ..legal }, hash, "the last entry's version"),
        (ForkEntry { version: genesis().version, ..legal }, hash, "entry 0's version"),
        (ForkEntry { epoch: 50, ..legal }, hash, "an epoch equal to the last entry's"),
        (ForkEntry { epoch: 49, ..legal }, hash, "an epoch below the last entry's"),
        (ForkEntry { epoch: u64::MAX, ..legal }, hash, "the epoch u64::MAX"),
        (ForkEntry { slot_ms: 1, ..legal }, hash, "an epoch under E_FLOOR_MS"),
        (ForkEntry { pq: true, ..legal }, hash, "a second pq"),
    ];
    for (entry, before, what) in refused {
        let picture = rig.store.picture();
        let answer = rig.admin_act(&Act::AddFork { entry, before });
        assert_eq!(answer.err(), Some(Refusal::ActRefused), "{what}");
        assert_eq!(rig.store.picture(), picture, "{what}: the schedule is unchanged");
    }
    // The same entry with a new version and the board's hash is taken; then the highest epoch below `u64::MAX`.
    rig.admin_act(&Act::AddFork { entry: legal, before: hash }).expect("added");
    let (_, hash) = held(&rig);
    let top = ForkEntry { epoch: u64::MAX - 1, version: [0, 0, 0, 5], ..legal };
    rig.admin_act(&Act::AddFork { entry: top, before: hash }).expect("added");
    assert_eq!(held(&rig).0.last(), Some(&top));
    assert_eq!(rig.store.seq(), 3);
}
