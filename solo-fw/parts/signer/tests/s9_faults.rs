//! Faults of the leanXMSS double: other digits the second time, another `P`, wrong values.
mod common;

use common::*;
use solo_api::records::*;
use solo_api::wire::{Begun, FINISH};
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

/// Finish under the fault: `SelfCheckFailed`, no signature byte in the reply, one anomaly, the entry committed.
fn faulty(fault: Fault, opens: usize) -> (Rig, Begun, u32) {
    let mut rig = Rig::new(1);
    let (begun, c) = rig.open(&body(&ATT, 1));
    rig.lean.set_fault(fault);
    rig.events.clear();
    let (answer, buffer) = rig.call_raw(FINISH, &rig.finish_payload(0, begun.e, &begun.m, c));
    assert_eq!(answer.err(), Some(Refusal::SelfCheckFailed), "{fault:?}");
    // A refusal leaves the reply buffer as it was: all zero.
    assert!(buffer.iter().all(|&b| b == 0), "{fault:?}: bytes in the reply");
    assert_eq!(counts(&mut rig), (1, 1, Phase::Active), "{fault:?}");
    assert_eq!(rig.store.record(0).expect("key 0").in_flight.map(|f| f.stage), Some(Stage::Committed { c }));
    // The leaf never opens again.
    assert_eq!(rig.events.count(&format!("lean.open {}", begun.e)), opens, "{fault:?}");
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, c)), Refusal::NoOpenEntry, "{fault:?}");
    assert_eq!(code(rig.finish(0, begun.e, &begun.m, Rig::bad_c(c))), Refusal::NoOpenEntry, "{fault:?}");
    (rig, begun, c)
}

#[test]
fn other_digits_the_second_time() {
    let (mut rig, begun, _) = faulty(Fault::DigitsAgain, 0);
    // Step 7, before the seed is unsealed.
    assert_eq!(rig.events.list().iter().filter(|e| e.starts_with("open ") || e.starts_with("lean.open")).count(), 0);
    // The same message gets the next leaf; the fault still on, its Finish fails the same way.
    let Reply::Begun(again) = rig.begin_at(0, 0, &body(&ATT, 1), begun.e + 1).expect("begun") else { panic!() };
    let c = rig.grind(0, again.e, &again.m, &again.r0);
    assert_eq!(code(rig.finish(0, again.e, &again.m, c)), Refusal::SelfCheckFailed);
    assert_eq!(counts(&mut rig).0, 2);
}

#[test]
fn another_p() {
    let (mut rig, begun, _) = faulty(Fault::Param, 0);
    // Step 8: the seed is unsealed, the chains are not touched.
    assert_eq!(rig.events.list().iter().filter(|e| e.starts_with("open ") || e.starts_with("lean.open")).collect::<Vec<_>>(), ["open Seed"]);
    // The fault gone, the next leaf signs.
    rig.lean.set_fault(Fault::None);
    let Reply::Begun(again) = rig.begin_at(0, 0, &body(&ATT, 1), begun.e + 1).expect("begun") else { panic!() };
    let c = rig.grind(0, again.e, &again.m, &again.r0);
    let Reply::Signed { signature, .. } = rig.finish(0, again.e, &again.m, c).expect("signed") else { panic!() };
    assert!(rig.trees[0].verifies(&again.m, &signature));
    assert_eq!(rig.events.count(&format!("lean.open {}", begun.e)), 0);
}

#[test]
fn wrong_values() {
    let (mut rig, begun, _) = faulty(Fault::Values, 1);
    // Step 9: the chains were opened once, wrong, and nothing left.
    assert_eq!(rig.events.list().iter().filter(|e| e.starts_with("open ") || e.starts_with("lean.open")).collect::<Vec<_>>(), ["open Seed", &format!("lean.open {}", begun.e)]);
    assert_eq!(rig.events.count("mask"), 0);
    rig.lean.set_fault(Fault::None);
    rig.sign(0, &body(&[10, 12], 1));
    assert_eq!(rig.events.count(&format!("lean.open {}", begun.e)), 1);
}

/// One digit falls after step 7, in the array itself, so that opening and completing the chains by that array agree.
#[test]
fn a_digit_lowered_after_the_check() {
    let (rig, begun, _) = faulty(Fault::DigitLowered, 1);
    // Step 9: the chains were opened, one of them too low, and nothing left.
    assert_eq!(rig.events.list().iter().filter(|e| e.starts_with("open ") || e.starts_with("lean.open")).collect::<Vec<_>>(), ["open Seed", &format!("lean.open {}", begun.e)]);
    assert_eq!(rig.events.count("mask"), 0);
}

/// The digits of the `R` that leaves are others than those the chains were opened at: refused before the chains are completed.
#[test]
fn other_digits_for_the_sent_randomizer() {
    let (rig, begun, c) = faulty(Fault::DigitsSent, 1);
    assert_ne!(c, 0);
    assert_eq!(rig.events.count(&format!("lean.open {}", begun.e)), 1);
    assert_eq!(rig.events.count("leaf"), 0);
    assert_eq!(rig.events.count("mask"), 0);
}
