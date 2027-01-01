//! The bucket: 35 at once, one per third of an epoch, a restart, a schedule entry with half the epoch length,
//! and a clock that goes back.
mod common;

use common::*;
use solo_api::records::*;
use solo_api::wire::Act;
use solo_api::*;

const THIRD: u64 = E_MIN / 3;

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

#[test]
fn thirty_five_at_once_then_one_per_third_of_an_epoch() {
    let mut rig = Rig::new(1);
    for k in 0..u64::from(D) {
        let signed = rig.sign(1, &body(&[320 + k], k as u8));
        assert_eq!(signed.e, GENERAL_START + k as u32);
    }
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 0);
    // The 36th, at once: `NoToken`; a restart gives none.
    let body36 = body(&[320 + u64::from(D)], 0);
    assert_eq!(code(rig.begin(1, &body36)), Refusal::NoToken);
    let mut rig = rig.restart();
    assert_eq!(code(rig.begin(1, &body36)), Refusal::NoToken);
    // One more after `E_min / 3` ms, and not 1 ms before: 3 tokens per `E_min`, rounding down.
    rig.tick.set(T0 + THIRD - 1);
    assert_eq!(code(rig.begin(1, &body36)), Refusal::NoToken);
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 0);
    rig.tick.set(T0 + THIRD);
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 1);
    let Reply::Begun(begun) = rig.begin(1, &body36).expect("begun") else { panic!() };
    assert_eq!(begun.e, GENERAL_START + u32::from(D));
    // Refusals are counted since the start: the one before the restart is gone.
    assert_eq!(rig.key_status(0).expect("key 0").cap_refusals, 2);
}

#[test]
fn half_the_epoch_length_doubles_the_rate_from_its_commit_on() {
    let half = ForkEntry { epoch: 1000, version: [0, 0, 0, 2], slot_ms: 6_000, slots_per_epoch: 32, pq: false };
    // Empty at `T0`; one token by `T0 + E_min/3` under the old rate, when the entry is committed.
    let mut rig = Rig::new(1);
    rig.spend(D);
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 0);
    rig.tick.set(T0 + THIRD);
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 1);
    rig.admin_act(&Act::AddFork { entry: half, before: fork_hash(&[genesis()]) }).expect("the entry is added");
    // By `T0 + 2 E_min/3`: two more under the new rate, three in all; not four (the first third counted twice over
    // at the new rate) and not two (the new rate not yet holding).
    rig.tick.set(T0 + 2 * THIRD);
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 3);
    assert_eq!(rig.store.board().expect("a board").schedule.entries[1], Some(half));
    // The next Begin writes what the RAM says.
    assert!(matches!(rig.begin(0, &body(&[10, 3000], 1)), Ok(Reply::Begun(_))));
    assert_eq!(rig.store.record(0).expect("key 0").bucket, 2 << 32);
    // A refused change leaves the old rate.
    let mut rig = Rig::new(1);
    rig.spend(D);
    rig.tick.set(T0 + THIRD);
    assert_eq!(code(rig.admin_act(&Act::AddFork { entry: ForkEntry { epoch: 0, ..half }, before: fork_hash(&[genesis()]) })), Refusal::ActRefused);
    rig.tick.set(T0 + 2 * THIRD);
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 2);
}

#[test]
fn a_clock_that_goes_back_pays_no_time_twice() {
    let mut rig = Rig::new(1);
    rig.spend(D - 1);
    // The last token, committed under a clock that went back to 0.
    rig.tick.set(0);
    assert!(matches!(rig.begin(0, &body(&[10, 2000], 1)), Ok(Reply::Begun(_))));
    assert_eq!(rig.store.record(0).expect("key 0").bucket, 0);
    // Forward again: one token at `T0 + E_min/3`, not before, and not the eight a second `T0` would give.
    rig.tick.set(T0 + THIRD - 1);
    assert_eq!(code(rig.begin(0, &body(&[10, 2001], 1))), Refusal::NoToken);
    rig.tick.set(T0 + THIRD);
    assert_eq!(rig.key_status(0).expect("key 0").tokens, 1);
    assert!(matches!(rig.begin(0, &body(&[10, 2001], 1)), Ok(Reply::Begun(_))));
}
