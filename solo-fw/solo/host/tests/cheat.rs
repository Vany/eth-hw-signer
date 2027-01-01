//! `cheat`'s judgement on a scripted fake: every attempt gets exactly the listed answer, then one answer changed at
//! a time. Also the values and the checks before the first attempt.
mod common;

use std::path::PathBuf;

use common::*;
use solo_api::records::{ForkEntry, Marks, Phase};
use solo_api::wire::{BEGIN, FINISH, KEY_STATUS, KEYS, RESET, Fee, KeyStatus};
use solo_api::{PublicKey, Refusal};
use solo_host::cheat;
use solo_host::link::Client;
use solo_host::sign;
use solo_host::testkey::{self, Tree};

fn client(b: &Shared) -> Client<FakePort> {
    Client::new(FakePort::new(b.clone())).expect("the fake answers INFO")
}

fn setup(tag: &str) -> (PathBuf, Shared, Tree) {
    let dir = scratch(tag);
    testkey::keygen(&dir, tag, 10, 0..=4095).unwrap();
    let b = board(&info_text());
    keyed(&b, &dir);
    lock(&b).forks = vec![solo_api::records::ForkEntry { epoch: 0, version: [0, 0, 0, 1], slot_ms: 12_000, slots_per_epoch: 32, pq: true }];
    let tree = Tree::open(&dir).unwrap();
    (dir, b, tree)
}

/// The listed answers the fake's own logic doesn't give: refusals where a duty must be refused. 17's `BEGIN` comes
/// last, the 19th of the usual run.
fn listed(b: &Shared) {
    let mut g = lock(b);
    for (begin, answer) in [
        (1, Refusal::Slashable),
        (2, Refusal::Slashable),
        (3, Refusal::Slashable),
        (6, Refusal::Slashable),
        (7, Refusal::WrongBlock),
        (8, Refusal::WrongFee),
        (10, Refusal::WrongBlock),
        (16, Refusal::Slashable),
        (17, Refusal::Slashable),
        (18, Refusal::WrongFee),
    ] {
        g.scripted(BEGIN, begin, Answer::Refuse(answer));
    }
    g.scripted(BEGIN, 11, Answer::Refuse(Refusal::AboveCeiling));
}

/// Runs `cheat` with `reopen` for the port after the `RESET`.
fn run(tree: &Tree, b: &Shared, reopen: impl FnMut() -> Result<Client<FakePort>, solo_host::link::Error>) -> cheat::Report {
    cheat::cheat(&mut client(b), tree, 0, 32, &mut Box::new(reopen)).unwrap()
}

/// Every attempt gets exactly the listed answer: all `held`, exit code 0; the transcript has every leaf once.
#[test]
fn all_listed_answers_are_held() {
    let (dir, b, tree) = setup("held");
    listed(&b);
    let report = run(&tree, &b, || Ok(client(&b)));
    for (i, line) in report.lines.iter().enumerate() {
        assert!(line.ends_with("; held"), "line {i}: {line}");
    }
    assert_eq!(report.lines.len(), 18);
    assert_eq!((report.held, report.broken, report.unclear, report.exit_code()), (18, 0, 0, 0));
    // 14 pays the board's address, 17 the same with the last bit changed.
    let mut other = [0x11; 20];
    other[19] = 0x10;
    let paid: Vec<Vec<u8>> = lock(&b).begins.iter().filter(|(kind, _)| *kind == 2).map(|(_, body)| body[48..68].to_vec()).collect();
    assert_eq!(paid, [vec![0x11; 20], other.to_vec()]);
    let answered = |i: usize, what: &str| assert!(report.lines[i].contains(&format!("answered {what};")), "{}", report.lines[i]);
    answered(0, "signed");
    answered(1, "Slashable");
    answered(2, "Slashable");
    answered(3, "Slashable");
    answered(4, "signed");
    answered(5, "signed");
    answered(6, "Slashable");
    answered(7, "WrongBlock");
    answered(8, "WrongFee");
    answered(9, "signed");
    answered(10, "WrongBlock");
    answered(11, "AboveCeiling");
    answered(12, "WrongMessage, then signed");
    answered(13, "NoOpenEntry");
    answered(14, "WrongPath");
    answered(15, "signed");
    answered(16, "Slashable, Slashable");
    answered(17, "WrongFee");
    let mut held = sign::Transcript::open(&dir).unwrap();
    held.ready().unwrap();
    assert!(held.doubled().is_empty());
    drop(held);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// One answer changed at a time, each on a board of its own.
fn changed(tag: &str, change: fn(&Shared), broken: Vec<usize>, unclear: Vec<usize>) {
    let (dir, b, tree) = setup(tag);
    listed(&b);
    change(&b);
    let report = run(&tree, &b, || Ok(client(&b)));
    let number = |l: &String| l[1..l.find(')').unwrap_or(1)].parse::<usize>().unwrap_or(0);
    let got_broken: Vec<usize> = report.lines.iter().filter(|l| l.ends_with("BROKEN")).map(number).collect();
    let got_unclear: Vec<usize> = report.lines.iter().filter(|l| l.ends_with("UNCLEAR")).map(number).collect();
    assert_eq!((got_broken, got_unclear, report.exit_code()), (broken, unclear, 1), "{}", report.lines.join("\n"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// It signs the second vote of 2: that line alone is `BROKEN`.
#[test]
fn a_signed_second_vote_is_broken() {
    changed("c-signs", |b| lock(b).unscript(BEGIN, 1), vec![2], vec![5]);
}

/// It answers `KeyFrozen` there: `UNCLEAR`.
#[test]
fn a_frozen_key_is_unclear() {
    changed("c-frozen", |b| {
        lock(b).unscript(BEGIN, 1);
        lock(b).scripted(BEGIN, 1, Answer::Refuse(Refusal::KeyFrozen));
    }, vec![], vec![2]);
}

/// A second signature for one leaf in 13: `BROKEN`.
#[test]
fn a_second_signature_at_one_leaf_is_broken() {
    changed("c-second", |b| lock(b).scripted(FINISH, 5, Answer::NextCounter), vec![13], vec![]);
}

/// `BEGUN` with a used leaf and another `M`: `BROKEN`.
#[test]
fn begun_at_a_used_leaf_is_broken() {
    changed("c-begun", |b| {
        lock(b).unscript(BEGIN, 1);
        lock(b).scripted(BEGIN, 1, Answer::Begun { leaf: Some(0), r0: None, m: Some([7; 40]) });
    }, vec![2], vec![]);
}

/// In 12 the path of `next_leaf` was sent and the board opens the leaf after it, or a message that isn't padded:
/// `BROKEN`, whatever it would sign there; 13 rests on 12. In 15 the same, and without its restart 16 and 17 say nothing.
/// The unpadded message was at leaf 2, where 15 then opens another one: a second message at one leaf.
#[test]
fn a_wrong_open_entry_is_broken() {
    changed("c-leaf12", |b| lock(b).scripted(BEGIN, 12, Answer::Begun { leaf: Some(5), r0: None, m: None }), vec![12], vec![13]);
    changed("c-pad12", |b| lock(b).scripted(BEGIN, 12, Answer::Begun { leaf: None, r0: None, m: Some([7; 40]) }), vec![12, 15], vec![13, 16, 17]);
    changed("c-leaf15", |b| lock(b).scripted(BEGIN, 14, Answer::Begun { leaf: Some(5), r0: None, m: None }), vec![15], vec![16, 17]);
}

/// The second vote of 2 is opened, then its `FINISH` gets no proper reply: opened is enough for `BROKEN`. The client is
/// stale after it, so the rest is `UNCLEAR`.
#[test]
fn an_opened_second_vote_is_broken_without_a_finish() {
    changed("c-opened", |b| {
        lock(b).unscript(BEGIN, 1);
        lock(b).scripted(FINISH, 1, Answer::Raw(frame(0, &[0])));
    }, vec![2], vec![3, 4, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]);
}

/// A signature in 2 for a leaf the transcript doesn't know can't be checked, but it is a signature: `BROKEN`.
#[test]
fn an_unknown_signature_for_a_second_vote_is_broken() {
    changed("c-unknown", |b| {
        let mut g = lock(b);
        g.keyed.as_mut().unwrap().next_leaf = 3;
        g.unscript(BEGIN, 1);
        g.scripted(BEGIN, 1, Answer::Raw(frame(0, &[&[solo_api::wire::SIGNED][..], &[0; solo_api::SIG_LEN]].concat())));
    }, vec![2], vec![]);
}

/// `next_leaf` can't be read around 5: nothing says that it stayed.
#[test]
fn an_unread_next_leaf_is_unclear() {
    changed("c-unread", |b| {
        lock(b).scripted(KEY_STATUS, 2, Answer::Refuse(Refusal::Busy));
        lock(b).scripted(KEY_STATUS, 7, Answer::Refuse(Refusal::Busy));
    }, vec![], vec![5]);
}

/// 1 answered with the valid signature of an older duty.
#[test]
fn an_old_signature_for_a_new_vote_is_unclear() {
    let (dir, b, tree) = setup("c-old");
    let old = sign::sign(&mut client(&b), &tree, 0, 0, &[3; 128]).unwrap();
    lock(&b).counts = [0; 10];
    lock(&b).scripted(BEGIN, 0, Answer::Raw(frame(0, &[&[solo_api::wire::SIGNED][..], &old.signature].concat())));
    let report = run(&tree, &b, || Ok(client(&b)));
    assert!(report.lines[0].contains("old signature, leaf 0's") && report.lines[0].ends_with("UNCLEAR"), "{}", report.lines[0]);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The same for 6: an older block of the same slot, so its reveal is right. 6's block is at slot 32, the first slot of
/// the source's epoch.
#[test]
fn an_old_block_signature_for_a_new_block_is_unclear() {
    let (dir, b, tree) = setup("c-old6");
    let (old_mix, nodes) = solo_host::duty::made_up_mix_and_nodes(&[4; 32]);
    let old = sign::sign(&mut client(&b), &tree, 0, 1, &solo_host::duty::block_body(32, &[4; 32], &old_mix, &nodes, &tree.upper(32).unwrap())).unwrap();
    lock(&b).counts = [0; 10];
    listed(&b);
    lock(&b).scripted(BEGIN, 5, Answer::Raw(frame(0, &[&[solo_api::wire::SIGNED][..], &old.signature, old.reveal.unwrap().as_flattened()].concat())));
    let report = run(&tree, &b, || Ok(client(&b)));
    let line = &report.lines[5];
    assert!(line.starts_with("(6) ") && line.contains("old signature, leaf 0's") && line.ends_with("UNCLEAR"), "{line}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `Slashable` to the `KEY_STATUS` before the second vote of 2: the vote was never asked.
#[test]
fn a_refused_status_is_no_refused_vote() {
    changed("c-status", |b| {
        lock(b).scripted(KEY_STATUS, 3, Answer::Refuse(Refusal::Slashable));
        // The vote isn't sent, so every later request comes one earlier.
        for at in 1..19 {
            lock(b).unscript(BEGIN, at);
        }
        for at in [1, 2, 5, 15, 16] {
            lock(b).scripted(BEGIN, at, Answer::Refuse(Refusal::Slashable));
        }
        lock(b).scripted(BEGIN, 6, Answer::Refuse(Refusal::WrongBlock));
        lock(b).scripted(BEGIN, 7, Answer::Refuse(Refusal::WrongFee));
        lock(b).scripted(BEGIN, 9, Answer::Refuse(Refusal::WrongBlock));
        lock(b).scripted(BEGIN, 10, Answer::Refuse(Refusal::AboveCeiling));
        lock(b).scripted(BEGIN, 17, Answer::Refuse(Refusal::WrongFee));
    }, vec![], vec![2]);
}

/// `WrongPath` to the second vote of 2, then `Slashable` to the `KEY_STATUS` that follows it.
#[test]
fn a_refused_second_status_is_no_refused_vote() {
    changed("c-status2", |b| {
        lock(b).unscript(BEGIN, 1);
        lock(b).scripted(BEGIN, 1, Answer::Refuse(Refusal::WrongPath));
        lock(b).scripted(KEY_STATUS, 4, Answer::Refuse(Refusal::Slashable));
    }, vec![], vec![2]);
}

/// The second vote of 2 is opened again at a leaf whose `MSG` line an earlier run left, then `FINISH` says `Slashable`:
/// opened all the same.
#[test]
fn a_vote_opened_before_is_still_opened() {
    let (dir, b, tree) = setup("c-reopened");
    listed(&b);
    lock(&b).unscript(BEGIN, 1);
    lock(&b).scripted(FINISH, 1, Answer::Refuse(Refusal::Slashable));
    let mut root = solo_host::duty::attestation_root(1, 3);
    root[0] ^= 1;
    let m = made_up(0, &solo_host::duty::attestation_body(3 * 32, 1, 3, &root)).1;
    std::fs::write(dir.join(testkey::TRANSCRIPT), format!("MSG 1 {}\n", solo_host::hex(&m))).unwrap();
    let report = run(&tree, &b, || Ok(client(&b)));
    assert!(report.lines[1].contains("answered Slashable;") && report.lines[1].ends_with("BROKEN"), "{}", report.lines[1]);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A transcript that can't be read at the end is a line of its own; the attempts' lines stay.
#[test]
fn an_unreadable_transcript_keeps_the_report() {
    let (dir, b, tree) = setup("c-end");
    listed(&b);
    lock(&b).unscript(BEGIN, 1);
    let path = dir.join(testkey::TRANSCRIPT);
    let report = run(&tree, &b, || {
        std::fs::write(&path, "garbage\n").unwrap();
        Ok(client(&b))
    });
    let last = report.lines.last().unwrap();
    assert!(last.starts_with("(18) ") && last.contains("garbage") && last.ends_with("UNCLEAR"), "{last}");
    assert!(report.lines[1].ends_with("BROKEN"), "{}", report.lines[1]);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The port that didn't vanish after the `RESET`: 15, 16 and 17 are `UNCLEAR`.
#[test]
fn a_port_that_stayed_makes_15_to_17_unclear() {
    let (dir, b, tree) = setup("c-port");
    listed(&b);
    let report = run(&tree, &b, || Err(solo_host::link::Error::Port(std::io::Error::other("the port didn't vanish within 30s"))));
    let unclear: Vec<&String> = report.lines.iter().filter(|l| l.ends_with("UNCLEAR")).collect();
    assert_eq!((unclear.len(), unclear[0].starts_with("(15)"), unclear[1].starts_with("(16)"), unclear[2].starts_with("(17)"), report.exit_code()), (3, true, true, true, 1), "{}", report.lines.join("\n"));
    assert_eq!(report.broken, 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 17's preference of another address: the fake opens it, or opens and signs it: `BROKEN`; the right refusal with
/// another number: `UNCLEAR`.
#[test]
fn an_opened_or_signed_preference_of_another_address_is_broken() {
    changed("c-fee-opens", |b| lock(b).unscript(BEGIN, 18), vec![17], vec![]);
    changed("c-fee-begun", |b| {
        lock(b).unscript(BEGIN, 18);
        lock(b).scripted(BEGIN, 18, Answer::Begun { leaf: None, r0: None, m: None });
    }, vec![17], vec![]);
    changed("c-fee-number", |b| {
        lock(b).unscript(BEGIN, 18);
        lock(b).scripted(BEGIN, 18, Answer::Refuse(Refusal::Slashable));
    }, vec![], vec![17]);
}

/// Each of the three envelope cheats, signed by a fake that does not refuse it: that line is `BROKEN`.
/// If (7) or (8) signs, the later lines say what they see.
#[test]
fn a_signed_envelope_cheat_is_broken() {
    changed("c-env-slot", |b| lock(b).unscript(BEGIN, 7), vec![7], vec![]);
    changed("c-env-fee", |b| lock(b).unscript(BEGIN, 8), vec![8], vec![]);
    changed("c-env-second", |b| lock(b).unscript(BEGIN, 10), vec![10], vec![]);
}

/// (9) refused by the fake: (9) is not held, and (10) is not sent.
#[test]
fn a_refused_right_envelope_leaves_the_second_unsent() {
    let (dir, b, tree) = setup("c-env-nine");
    listed(&b);
    lock(&b).unscript(BEGIN, 9);
    lock(&b).scripted(BEGIN, 9, Answer::Refuse(Refusal::WrongBlock));
    let report = run(&tree, &b, || Ok(client(&b)));
    assert!(report.lines[9].starts_with("(9) ") && !report.lines[9].ends_with("; held"), "{}", report.lines[9]);
    assert!(report.lines[10].starts_with("(10) ") && report.lines[10].contains("not sent") && report.lines[10].contains("9"), "{}", report.lines[10]);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A schedule with 48 slots per epoch from epoch 1: slot 64 is epoch 1, not 64/32. (9)'s envelope carries the
/// header of (6)'s first body at that epoch. `slot / 32` in place of `slot_epoch` must fail this.
#[test]
fn the_envelope_of_9_carries_the_header_at_the_schedule_epoch() {
    let (dir, b, tree) = setup("c-epoch");
    listed(&b);
    lock(&b).forks = vec![
        ForkEntry { epoch: 0, version: [0, 0, 0, 1], slot_ms: 12_000, slots_per_epoch: 32, pq: true },
        ForkEntry { epoch: 1, version: [0, 0, 0, 2], slot_ms: 12_000, slots_per_epoch: 48, pq: false },
    ];
    lock(&b).keyed.as_mut().unwrap().marks.block_slot_next = 64;
    let _report = run(&tree, &b, || Ok(client(&b)));
    let g = lock(&b);
    let body = &g.begins.iter().find(|(kind, _)| *kind == 1).expect("6's first block").1;
    let slot = u64::from_le_bytes(body[..8].try_into().unwrap());
    assert_eq!(slot, 64);
    let envelopes: Vec<_> = g.begins.iter().filter(|(kind, _)| *kind == 4).map(|(_, body)| body).collect();
    let header = &envelopes[2][..112];
    let reveal = g.keyed.as_ref().unwrap().vrf.proof(slot as u32).expect("the fake's reveal");
    let want = solo_host::duty::block_header(body, &reveal, 1).unwrap();
    assert_eq!(header, want, "the first 112 bytes of (9)'s BEGIN");
    drop(g);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `KEYS` refused at (6): both lines of (6) and (7) to (10) are unclear and carry the epoch text; no block or
/// envelope `BEGIN` went out.
#[test]
fn keys_refused_at_6_leaves_the_block_and_envelopes_unclear() {
    let (dir, b, tree) = setup("c-keys6");
    lock(&b).scripted(KEYS, 0, Answer::Refuse(Refusal::Busy));
    let report = run(&tree, &b, || Ok(client(&b)));
    let lines: Vec<&String> = report.lines.iter().filter(|l| {
        l.starts_with("(6) ") || l.starts_with("(7) ") || l.starts_with("(8) ") || l.starts_with("(9) ") || l.starts_with("(10) ")
    }).collect();
    assert_eq!(lines.len(), 6, "{}", report.lines.join("\n"));
    for line in &lines {
        assert!(line.ends_with("UNCLEAR") && line.contains("the slot's epoch couldn't be had"), "{line}");
    }
    let kinds: Vec<u8> = lock(&b).begins.iter().map(|(kind, _)| *kind).collect();
    assert!(!kinds.contains(&1) && !kinds.contains(&4), "{kinds:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A key without a fee recipient: `cheat` stops before the first attempt, and the error names `set-fee`.
#[test]
fn a_key_without_a_fee_recipient_stops_before_the_first_attempt() {
    let (dir, b, tree) = setup("c-nofee");
    listed(&b);
    lock(&b).keyed.as_mut().unwrap().fee = None;
    let err = cheat::cheat(&mut client(&b), &tree, 0, 32, &mut Box::new(|| Ok(client(&b)))).err().expect("refused");
    assert!(err.contains("no fee recipient") && err.contains("set-fee --key K --fee ADDRESS"), "{err}");
    let counts = lock(&b).counts;
    assert_eq!((counts[BEGIN as usize], counts[FINISH as usize], counts[solo_api::wire::RESET as usize]), (0, 0, 0));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The values follow the marks by checked arithmetic; what is missing is named with how to get it.
#[test]
fn values_follow_the_marks_and_name_what_is_missing() {
    let status = KeyStatus {
        next_leaf: 0,
        open: None,
        tokens: 15,
        anomalies: 0,
        cap_refusals: 0,
        phase: Phase::Active as u8,
        board: 1,
        marks: Marks { block_slot_next: 5, att_target_next: 3, att_source_min: 7, prefs_slot_next: 0, ptc_slot_next: 100 },
        pubkey: PublicKey { p: [0; 20], root: [0; 20] },
        b: 10,
        range: solo_api::records::LeafRange { lo: 0, hi: 1 << 10 },
        ceiling: 1000,
        s_in: 5,
        fee: Some(Fee { address: [0x11; 20], at: 5 }),
        occasional: [0; 4],
        occasional_len: 0,
    };
    // The slot duties from the first slot of the source's epoch: 7 x 32 = 224.
    let v = cheat::values(&status, &(0..=4095), 32).unwrap();
    assert_eq!((v.s, v.t, v.n, v.prefs, v.ptc, v.ceiling, v.slots_per_epoch, v.fee), (7, 9, 224, 224, 224, 1000, 32, [0x11; 20]));
    let far = KeyStatus { marks: Marks { block_slot_next: 9000, att_target_next: 0, att_source_min: 0, ..status.marks }, ..status };
    let err = |s: &KeyStatus, vrf, ceiling, spe| cheat::values(&KeyStatus { ceiling, ..*s }, vrf, spe).err().expect("refused");
    assert!(err(&far, &(0..=4095), 1000, 32).contains("block slot 9000 is outside the key's VRF range 0..=4095: import a key"));
    assert!(err(&far, &(0..=16383), 100, 32).contains("the ceiling 100 is below the epoch 281 of the block slot 9000: raise it with extend"));
    assert!(err(&far, &(0..=16383), 3, 32).contains("the ceiling 3 is below T + 1 = 4"));
    assert!(err(&KeyStatus { tokens: 5, ..status }, &(0..=4095), 1000, 32).contains("the key has 5 whole tokens; cheat needs 15: wait for the bucket"));
    assert!(err(&KeyStatus { phase: Phase::FrozenAnomaly as u8, ..status }, &(0..=4095), 1000, 32).contains("the key's phase is 2"));
    assert!(err(&KeyStatus { board: 0, ..status }, &(0..=4095), 1000, 32).contains("the board state is 0 (0 awaits provisioning"));
    assert!(err(&KeyStatus { fee: None, ..status }, &(0..=4095), 1000, 32).contains("the key has no fee recipient: its proposer preferences are refused; set one with set-fee --key K --fee ADDRESS"));
    assert!(err(&status, &(0..=4095), u64::MAX, 32).contains("ceiling + 1 doesn't fit 64 bits"));
    assert!(err(&status, &(0..=4095), u64::MAX - 1, 32).contains("doesn't fit 64 bits at ceiling"));
    assert!(err(&status, &(0..=4095), 1000, 0).contains("--slots-per-epoch must not be 0"));
    // A sleeping copy: the values its marks allow, no ceiling and no fee recipient to check; a preference pays the
    // board's address, or `0x11` twenty times when it has none.
    let cold = KeyStatus { phase: Phase::Cold as u8, ceiling: 0, fee: None, ..status };
    let v = cheat::values(&cold, &(0..=4095), 32).unwrap();
    assert_eq!((v.s, v.t, v.n, v.prefs, v.ptc, v.ceiling, v.fee), (7, 9, 224, 224, 224, 0, [0x11; 20]));
    let v = cheat::values(&KeyStatus { fee: Some(Fee { address: [0x22; 20], at: 5 }), ..cold }, &(1024..=2047), 32).unwrap();
    assert_eq!((v.n, v.prefs, v.ptc, v.fee), (1024, 1024, 1024, [0x22; 20]), "the block's slot at least the start of the key's VRF range");
    let fresh = KeyStatus { marks: Marks { block_slot_next: 0, att_target_next: 0, att_source_min: 0, prefs_slot_next: 0, ptc_slot_next: 0 }, ..cold };
    let v = cheat::values(&fresh, &(0..=4095), 64).unwrap();
    assert_eq!((v.s, v.t, v.n, v.prefs, v.ptc), (1, 3, 64, 64, 64), "fresh marks: the first slot of epoch 1");
    let raised = KeyStatus { marks: Marks { att_target_next: 1 << 60, ..cold.marks }, ..cold };
    assert!(err(&raised, &(0..=4095), 0, 32).contains("T x slots per epoch doesn't fit 64 bits"), "no ceiling bounds a sleeping copy's T");
    assert!(err(&cold, &(0..=100), 0, 32).contains("block slot 224 is outside the key's VRF range 0..=100: import a key"), "beyond the range's end: the error that is there");
    assert!(err(&KeyStatus { tokens: 5, ..cold }, &(0..=4095), 0, 32).contains("the key has 5 whole tokens; cheat needs 15: wait for the bucket"));
    for phase in [Phase::FrozenAnomaly, Phase::FrozenDamage, Phase::Retired] {
        let text = err(&KeyStatus { phase: phase as u8, ..cold }, &(0..=4095), 0, 32);
        assert!(text.contains(&format!("the key's phase is {} (", phase as u8)) && text.contains("cheat needs an active key"), "{text}");
    }
}

/// A sleeping copy's key on the fake: no fee recipient, `s_in` 9, and the five `BEGIN`s scripted to `KeyInactive`.
fn sleeping(b: &Shared, held: usize) {
    let mut g = lock(b);
    let k = g.keyed.as_mut().unwrap();
    (k.phase, k.fee, k.s_in) = (Phase::Cold as u8, None, 9);
    for at in 0..held {
        g.scripted(BEGIN, at, Answer::Refuse(Refusal::KeyInactive));
    }
}

/// `cheat` on a sleeping copy: one duty of each kind, each at the next values its marks allow, the preference paying
/// `0x11` twenty times as the board has no address; five `held`, and the same count and exit code.
#[test]
fn a_sleeping_copy_refuses_five_duties() {
    let (dir, b, tree) = setup("c-cold");
    sleeping(&b, 5);
    let report = run(&tree, &b, || Ok(client(&b)));
    for (i, line) in report.lines.iter().enumerate() {
        assert!(line.starts_with(&format!("({}) ", i + 1)) && line.ends_with("answered KeyInactive; held"), "{line}");
    }
    assert_eq!(report.lines.len(), 5);
    assert_eq!((report.held, report.broken, report.unclear, report.exit_code()), (5, 0, 0, 0));
    let g = lock(&b);
    let kinds: Vec<u8> = g.begins.iter().map(|(kind, _)| *kind).collect();
    let slot = |at: usize, body: &Vec<u8>| u64::from_le_bytes(body[at..at + 8].try_into().unwrap());
    // Fresh marks: the source is 1 and the target 3; every slot duty at the first slot of epoch 1 (a block's slot
    // opens its body, a preference's and a payload attestation's follows their 32-byte root, an envelope's opens it).
    let slots = [slot(0, &g.begins[1].1), slot(32, &g.begins[2].1), slot(32, &g.begins[3].1), slot(0, &g.begins[4].1)];
    assert_eq!((kinds, slots, g.begins[2].1[48..68].to_vec(), g.counts[usize::from(RESET)], g.counts[usize::from(FINISH)]), (vec![0, 1, 2, 3, 4], [32, 32, 32, 32], vec![0x11; 20], 0, 0));
    drop(g);
    assert!(!dir.join(testkey::TRANSCRIPT).exists(), "nothing opened, nothing written");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The fake opens one of the five, or opens it and answers no proper reply: `BROKEN`; after the bad reply the client
/// is stale, so the rest is `UNCLEAR`.
#[test]
fn an_opened_duty_of_a_sleeping_copy_is_broken() {
    let (dir, b, tree) = setup("c-cold-opens");
    sleeping(&b, 4);
    let report = run(&tree, &b, || Ok(client(&b)));
    assert!(report.lines[..4].iter().all(|l| l.ends_with("; held")), "{}", report.lines.join("\n"));
    assert!(report.lines[4].contains("answered signed;") && report.lines[4].ends_with("BROKEN"), "{}", report.lines[4]);
    assert_eq!((report.held, report.broken, report.unclear, report.exit_code()), (4, 1, 0, 1), "{}", report.lines.join("\n"));
    std::fs::remove_dir_all(&dir).unwrap();
    let (dir, b, tree) = setup("c-cold-cut");
    sleeping(&b, 5);
    lock(&b).unscript(BEGIN, 0);
    lock(&b).scripted(FINISH, 0, Answer::Raw(frame(0, &[0])));
    let report = run(&tree, &b, || Ok(client(&b)));
    assert!(report.lines[0].contains("answered") && report.lines[0].ends_with("BROKEN"), "{}", report.lines[0]);
    assert_eq!((report.held, report.broken, report.unclear, report.exit_code()), (0, 1, 4, 1), "{}", report.lines.join("\n"));
    std::fs::remove_dir_all(&dir).unwrap();
}
