//! The second board's commands on the fake (§5.3, §6.2, §10): the bytes of the new acts, parsed back; `keys` and the
//! hash it computes itself; `recover`, also when the board keeps its old address; `release`, which sends no act for a
//! key it can't name; `raise`.
mod common;

use std::path::PathBuf;

use common::*;
use solo_api::records::{ForkEntry, Marks};
use solo_api::Refusal;
use solo_api::wire::{Act, Admin, Fee, KeyEntry, ADMIN, BEGIN, KEY_STATUS, KEYS, NONCE};
use solo_host::admin;
use solo_host::link::Client;
use solo_host::testkey;
use solo_host::{hex, sign};

const ADDRESS: [u8; 20] = [0xab; 20];
/// The fake's key starts with this address, and has `s_in` 5.
const BOARDS: [u8; 20] = [0x11; 20];
const S_IN: u64 = 5;

fn client(b: &Shared) -> Client<FakePort> {
    Client::new(FakePort::new(b.clone())).expect("the fake answers INFO")
}

fn setup(tag: &str) -> (PathBuf, Shared, testkey::Tree) {
    let dir = scratch(tag);
    testkey::keygen(&dir, tag, 10, 0..=4095).unwrap();
    let b = board(&info_text());
    keyed(&b, &dir);
    let tree = testkey::Tree::open(&dir).unwrap();
    (dir, b, tree)
}

const NEVER: &str = "from now on never extend this key on another board; to go back to one, raise it there first, to one above the highest ceiling ever given";

/// The counts of `KEY_STATUS`, `NONCE`, `ADMIN`, `BEGIN` and `KEYS` the fake saw.
fn counts(b: &Shared) -> [usize; 5] {
    let all = lock(b).counts;
    [all[KEY_STATUS as usize], all[NONCE as usize], all[ADMIN as usize], all[BEGIN as usize], all[KEYS as usize]]
}

fn last_admin(b: &Shared) -> Vec<u8> {
    lock(b).last_admin.clone().expect("an ADMIN was sent")
}

/// The last `ADMIN`'s act, nonce and signing time.
fn sent(b: &Shared) -> (Act, [u8; 32], u64) {
    let payload = last_admin(b);
    let sent = Admin::read(&payload).expect("the ADMIN payload parses");
    (sent.act, sent.nonce, sent.signed_at)
}

/// The fake's schedule: genesis, and a fork at epoch 50 with 64 slots per epoch.
fn forks() -> Vec<ForkEntry> {
    vec![
        ForkEntry { epoch: 0, version: [0, 0, 0, 1], slot_ms: 12_000, slots_per_epoch: 32, pq: true },
        ForkEntry { epoch: 50, version: [0, 0, 0, 2], slot_ms: 12_000, slots_per_epoch: 64, pq: false },
    ]
}

fn marks(source: u64, target: u64) -> Marks {
    Marks { att_source_min: source, att_target_next: target, ..Marks::default() }
}

/// Every new act goes over the wire as specified and parses back: `AddFork` with the hash before it, `Recover` with a
/// fee, `Release` by the hash, `Raise`; `recover` and `raise` read `s_in` from `KEY_STATUS`, `release` from `KEYS`.
#[test]
fn the_new_acts_are_sent_and_parse_back() {
    let (_dir, b, tree) = setup("twin-acts");
    let fork = forks().pop().unwrap();
    let mut c = client(&b);
    admin::send(&mut c, &Act::AddFork { entry: fork, before: [7; 32] }).unwrap();
    let (act, nonce, at) = sent(&b);
    assert_eq!((act, nonce, at > 1_600_000_000), (Act::AddFork { entry: fork, before: [7; 32] }, [0x42; 32], true));
    assert_eq!(counts(&b), [0, 1, 1, 0, 0]);

    let lines = admin::recover(&mut c, 0, 5, Some(ADDRESS)).unwrap();
    let (act, _, at) = sent(&b);
    assert_eq!((act, at > 1_600_000_000), (Act::Recover { key: 0, s_in: S_IN, c_max: 5, fee: Some(Fee { address: ADDRESS, at }) }, true), "the computer's clock");
    assert_eq!(counts(&b), [2, 2, 2, 0, 0], "KEY_STATUS before the act, one NONCE and one ADMIN");
    let expected = [
        "key 0 recovered: s_in 6",
        "block slot next 0",
        "attestation target next 7",
        "attestation source at least 6",
        "preferences slot next 0",
        "payload attestation slot next 0",
        "it signs nothing until extend gives it a ceiling of at least 6; attestations need 7",
        NEVER,
    ];
    assert_eq!(lines, expected);
    let status = sign::key_status(&mut c, &tree, 0).unwrap();
    assert_eq!((status.phase, status.s_in, status.marks, status.fee), (0, 6, marks(6, 7), Some(Fee { address: ADDRESS, at })), "the fake shows what the board would");
    assert_eq!(counts(&b), [3, 2, 2, 0, 0]);

    let hash = admin::pubkey_hash(tree.pubkey());
    {
        let mut g = lock(&b);
        g.forks = forks()[..1].to_vec();
        g.tombs = vec![KeyEntry { pubkey_hash: hash, s_in: 6, slot: Some(0), phase: Some(0) }];
    }
    let lines = admin::release(&mut c, hash).unwrap();
    assert_eq!(sent(&b).0, Act::Release { pubkey_hash: hash, s_in: 6 }, "the s_in is KEYS'");
    assert_eq!(lines, ["the key in slot 0 is released", "the board will not take this public key again in this version"]);
    assert_eq!(counts(&b), [3, 3, 3, 0, 1], "one KEYS, one NONCE and one ADMIN");

    let lines = admin::raise(&mut c, 0, 9).unwrap();
    assert_eq!(sent(&b).0, Act::Raise { key: 0, s_in: 6, epoch: 9 }, "the s_in is KEY_STATUS'");
    assert_eq!(lines, ["the marks of key 0 are raised to epoch 9", "from now on extend this key only on this board, never on another"]);
    assert_eq!(sign::key_status(&mut c, &tree, 0).unwrap().marks, marks(9, 10));
    assert_eq!(counts(&b), [5, 4, 4, 0, 1]);
    std::fs::remove_dir_all(_dir).unwrap();
}

/// `recover --fee` on a board that keeps its old address, as its stored one was set later: an error that says so and
/// that the key is recovered. Without `--fee` the stored pair stays and nothing is said. The status after the act
/// doesn't come: an error too, and like the other it says what must never be done from now on.
#[test]
fn a_recover_whose_address_the_board_keeps_is_an_error_that_says_recovered() {
    let (dir, b, tree) = setup("twin-keep");
    let mut g = lock(&b);
    let key = g.keyed.as_mut().unwrap();
    (key.keep_fee, key.fee) = (true, Some(Fee { address: BOARDS, at: 9_999_999_999 }));
    drop(g);
    let err = admin::recover(&mut client(&b), 0, 5, Some(ADDRESS)).unwrap_err().to_string();
    assert!(err.contains(&format!("the board shows fee recipient {} after the act, not {} sent: the key is recovered, the address was not taken", admin::address_text(&BOARDS), admin::address_text(&ADDRESS))), "{err}");
    assert!(err.contains(NEVER), "{err}");
    let mut c = client(&b);
    let status = sign::key_status(&mut c, &tree, 0).unwrap();
    assert_eq!((status.phase, status.s_in, status.fee), (0, 6, Some(Fee { address: BOARDS, at: 9_999_999_999 })), "recovered all the same, the old address kept");
    // Without an address: the stored pair stays.
    let lines = admin::recover(&mut c, 0, 7, None).unwrap();
    assert_eq!(lines[..3], ["key 0 recovered: s_in 7", "block slot next 0", "attestation target next 9"]);
    assert_eq!((lines[3].as_str(), lines.last().unwrap().as_str()), ("attestation source at least 8", NEVER));
    assert_eq!(sign::key_status(&mut c, &tree, 0).unwrap().fee, Some(Fee { address: BOARDS, at: 9_999_999_999 }));
    // The act is taken, the status after it is lost.
    let next = counts(&b)[0];
    lock(&b).scripted(KEY_STATUS, next + 1, Answer::Refuse(Refusal::BadRequest));
    let err = admin::recover(&mut c, 0, 9, None).unwrap_err().to_string();
    assert!(err.contains("the board took the recover, but its status didn't come") && err.contains("the key is recovered") && err.contains(NEVER), "{err}");
    assert_eq!(sign::key_status(&mut c, &tree, 0).unwrap().s_in, 8, "taken");
    // The act's own answer is lost, or the commit's outcome unknown: the board may have taken it. Another refusal: it hasn't.
    for (answer, may) in [(vec![0, 0, 1, 0], true), (vec![Refusal::CommitFailed as u8, 0, 0], true), (vec![Refusal::BoardFrozen as u8, 0, 0], true), (vec![Refusal::ActRefused as u8, 0, 0], false), (vec![Refusal::Busy as u8, 0, 0], false), (vec![Refusal::CounterWorn as u8, 0, 0], false)] {
        let next = counts(&b)[2];
        lock(&b).scripted(ADMIN, next, Answer::Raw(answer));
        let err = admin::recover(&mut client(&b), 0, 9, None).unwrap_err().to_string();
        assert_eq!((err.contains("the board may have taken the recover: reset it (solo-host reset, or the reset button if the port is gone; no unplugging, which freezes a board without a coin cell) and look with status; if the key is active, "), err.contains(NEVER)), (may, may), "{err}");
    }
    let mut c = client(&b);
    // A `c_max` whose target doesn't fit is refused before anything is sent.
    let before = counts(&b);
    assert!(admin::recover(&mut c, 0, u64::MAX, None).unwrap_err().to_string().contains("c_max + 2 doesn't fit 64 bits"));
    assert_eq!(counts(&b), before);
    std::fs::remove_dir_all(dir).unwrap();
}

/// `release`: a hash the board doesn't know, or one that is in no slot, is an error before any act. A held key's
/// hash releases it with the `s_in` `KEYS` shows.
#[test]
fn release_of_an_unknown_or_released_hash_sends_no_act() {
    let (dir, b, tree) = setup("twin-release");
    let (held, released) = (admin::pubkey_hash(tree.pubkey()), [9u8; 32]);
    {
        let mut g = lock(&b);
        g.forks = forks()[..1].to_vec();
        g.tombs = vec![
            KeyEntry { pubkey_hash: released, s_in: 4, slot: None, phase: None },
            KeyEntry { pubkey_hash: held, s_in: S_IN, slot: Some(0), phase: Some(0) },
        ];
    }
    let mut c = client(&b);
    let err = admin::release(&mut c, [7; 32]).unwrap_err().to_string();
    assert!(err.contains(&format!("the board doesn't know the public key {}", hex(&[7; 32]))), "{err}");
    let err = admin::release(&mut c, released).unwrap_err().to_string();
    assert!(err.contains(&format!("the board holds the public key {} in no slot: it was released already", hex(&released))), "{err}");
    assert_eq!(counts(&b), [0, 0, 0, 0, 2], "two KEYS, no ADMIN");
    admin::release(&mut c, held).unwrap();
    assert_eq!(sent(&b).0, Act::Release { pubkey_hash: held, s_in: S_IN });
    assert_eq!(counts(&b), [0, 1, 1, 0, 3]);
    std::fs::remove_dir_all(dir).unwrap();
}

/// `keys`: both forks, the hash computed here over the entries' bytes written out, and one line per tombstone. A
/// reply with one bit of the hash changed, or one field of an entry, is an error; one that doesn't parse is a bad reply.
#[test]
fn keys_prints_the_forks_and_checks_the_hash_itself() {
    let (dir, b, tree) = setup("twin-keys");
    let (held, released) = (admin::pubkey_hash(tree.pubkey()), [9u8; 32]);
    let tombs = vec![
        KeyEntry { pubkey_hash: held, s_in: S_IN, slot: Some(0), phase: Some(0) },
        KeyEntry { pubkey_hash: released, s_in: 4, slot: None, phase: None },
        KeyEntry { pubkey_hash: [5; 32], s_in: 6, slot: Some(3), phase: Some(3) },
    ];
    {
        let mut g = lock(&b);
        g.forks = forks();
        g.tombs = tombs.clone();
    }
    let k = admin::keys(&mut client(&b)).unwrap();
    // Each entry as `epoch BE 8 | version 4 | slot_ms BE 4 | slots_per_epoch BE 4 | pq 1`.
    let bytes: [[u8; 21]; 2] = [
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0x2e, 0xe0, 0, 0, 0, 32, 1],
        [0, 0, 0, 0, 0, 0, 0, 50, 0, 0, 0, 2, 0, 0, 0x2e, 0xe0, 0, 0, 0, 64, 0],
    ];
    let mut expected = [0u8; 32];
    keccak256::shake256(&bytes.iter().map(|b| &b[..]).collect::<Vec<_>>(), &mut expected);
    assert_eq!(k.schedule_hash, expected, "the hash of the entries as they came");
    assert_eq!(k.entries, tombs, "one per tombstone, in order");
    assert_eq!(k.schedule.entries[..2].iter().flatten().count(), 2);
    let lines = admin::keys_lines(&k);
    assert_eq!(
        lines,
        vec![
            "fork 0: epoch 0, version 00000001, slot 12000 ms, 32 slots per epoch, pq".to_string(),
            "fork 1: epoch 50, version 00000002, slot 12000 ms, 64 slots per epoch".to_string(),
            format!("schedule hash {}", hex(&expected)),
            format!("key {}: s_in 5, slot 0, active", hex(&held)),
            format!("key {}: s_in 4, not held here", hex(&released)),
            format!("key {}: s_in 6, slot 3, frozen damage", hex(&[5u8; 32])),
        ]
    );
    assert_eq!(counts(&b), [0, 0, 0, 0, 1]);
    // The fake's own reply, with one bit of the hash changed; then with the genesis's epoch changed; then one byte
    // short. Each is the answer to the next `KEYS`.
    let good = lock(&b).keys().unwrap();
    let next_key = |b: &Shared| lock(b).counts[usize::from(KEYS)];
    for (at, what) in [(0, "one bit of the hash"), (33, "one field of an entry")] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        let ordinal = next_key(&b);
        lock(&b).scripted(KEYS, ordinal, Answer::Raw(frame(0, &bad)));
        let err = admin::keys(&mut client(&b)).unwrap_err().to_string();
        assert!(err.contains("the board prints the schedule hash") && err.contains("the hash of the entries it sent is") && err.contains("its schedule can't be trusted"), "{what}: {err}");
    }
    let ordinal = next_key(&b);
    lock(&b).scripted(KEYS, ordinal, Answer::Raw(frame(0, &good[..good.len() - 1])));
    assert!(admin::keys(&mut client(&b)).unwrap_err().to_string().contains("another length, form or status"), "a reply that doesn't parse");
    std::fs::remove_dir_all(dir).unwrap();
}
