//! One signature of each kind, and 64 in a row.
mod common;

use common::*;
use solo_api::records::*;
use solo_api::seams::DutyKind;
use solo_api::*;

const FIRST: u32 = GENERAL_START;

/// A duty of each kind at slot `s`: an attestation from the slot's epoch to the next, and the others at `s`.
/// The envelope stands for the block `body(&[s], s as u8)`.
fn duties(s: u64) -> [(u8, Vec<u8>); 5] {
    let att = [s / 32, s / 32 + 1];
    [
        (DutyKind::Attestation as u8, body(&att, s as u8)),
        (DutyKind::Block as u8, body(&[s], s as u8)),
        (DutyKind::ProposerPreferences as u8, body(&[s], s as u8)),
        (DutyKind::PayloadAttestation as u8, body(&[s], s as u8)),
        (DutyKind::PayloadEnvelope as u8, envelope_body(s, s as u8, 1, false)),
    ]
}

/// Each kind signs once: upstream verifies, `R` is `R0 + c`, the events come in the order of §7.3, a block carries
/// its reveal, and the record ends with the entry committed and the marks raised.
#[test]
fn one_signature_of_each_kind() {
    let mut rig = Rig::new(1);
    let (mut last, mut messages) = (None, Vec::new());
    for (k, (kind, body)) in duties(320).into_iter().enumerate() {
        rig.events.clear();
        let seq = rig.store.seq();
        let signed = rig.sign(kind, &body);
        messages.push(signed.m);
        assert!(rig.trees[0].verifies(&signed.m, &signed.signature), "kind {kind}");
        assert_eq!(&signed.signature[..4], &(FIRST + k as u32).to_be_bytes());
        assert_eq!(&signed.signature[4..N + 4], &plus(&signed.r0, signed.c));
        let mut order = Vec::new();
        if kind == DutyKind::Block as u8 {
            order.push("open Vrf".to_owned());
        }
        order.extend([
            format!("commit {}", seq + 1),
                "open Prf".to_owned(),
                format!("commit {}", seq + 2),
                "reply".to_owned(),
                format!("commit {}", seq + 3),
                "open Seed".to_owned(),
                format!("lean.open {}", FIRST + k as u32),
                "reply".to_owned(),
        ]);
        assert_eq!(rig.order(), order);
        assert_eq!(signed.reveal, (kind == DutyKind::Block as u8).then(|| rig.reveal(0, 320)));
        last = Some(signed);
    }
    let Signed { e, r0, m, c, .. } = last.expect("five signatures");
    let record = rig.store.record(0).expect("key 0");
    assert_eq!(record.next_leaf, FIRST + 5);
    assert_eq!(record.marks, Marks { block_slot_next: 321, att_target_next: 12, att_source_min: 10, prefs_slot_next: 321, ptc_slot_next: 321 });
    assert_eq!(record.in_flight, Some(InFlight { e, m, r0: Some(r0), stage: Stage::Committed { c } }));
    let [a, b, p, t, env]: [Message; 5] = messages.try_into().expect("five messages");
    assert_eq!(record.last_m, [Some(a), Some(b), Some(p), Some(t), Some(env)]);
    assert_eq!((record.bucket, record.anomalies), (u64::from(D - 5) << 32, 0));
}

/// 64 signatures in a row, with time passing (one token's worth before each), use 64 different leaves and all verify.
#[test]
fn sixty_four_signatures_in_a_row_use_64_leaves() {
    let mut rig = Rig::new(1);
    let mut leaves = Vec::new();
    for k in 0..64u64 {
        rig.tick.set(T0 + k * E_MIN / 3);
        let signed = rig.sign(1, &body(&[320 + 16 * k], k as u8));
        assert!(rig.trees[0].verifies(&signed.m, &signed.signature), "signature {k}");
        leaves.push(signed.e);
    }
    assert_eq!(leaves, (FIRST..FIRST + TREE_LEAVES).collect::<Vec<_>>());
    let status = rig.key_status(0).expect("key 0");
    // 35 tokens at the start, one per step from the second signature on, 64 spent.
    assert_eq!((status.next_leaf, status.open, status.tokens, status.cap_refusals), (FIRST + 64, None, 34, 0));
}
