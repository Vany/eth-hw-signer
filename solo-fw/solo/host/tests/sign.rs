//! `sign` end to end on the fake board, and every way the board's answer can be wrong.
mod common;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::*;
use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};
use solo_api::wire::{BEGIN, FINISH, KeyStatus};
use solo_api::{Refusal};
use solo_host::link::Client;
use solo_host::sign::{sign, sign_seen, Error, Seen, Transcript};
use solo_host::testkey::{self, Tree};

const ATTEST: u8 = 0;
const BLOCK: u8 = 1;

/// A key directory and a fake board that holds the key.
fn setup(tag: &str) -> (PathBuf, Shared, Tree) {
    let dir = scratch(tag);
    testkey::keygen(&dir, tag, 10, 0..=4095).unwrap();
    let b = board(&info_text());
    keyed(&b, &dir);
    let tree = Tree::open(&dir).unwrap();
    (dir, b, tree)
}

fn client(b: &Shared) -> Client<FakePort> {
    Client::new(FakePort::new(b.clone())).expect("the fake answers INFO")
}

fn body(k: u8) -> Vec<u8> {
    vec![k; 128]
}

fn block_body(slot: u64) -> Vec<u8> {
    let mut body = vec![0u8; solo_api::wire::BLOCK_BODY];
    body[..8].copy_from_slice(&slot.to_le_bytes());
    body
}

fn transcript(dir: &Path) -> String {
    std::fs::read_to_string(dir.join(testkey::TRANSCRIPT)).unwrap_or_default()
}

fn pk(tree: &Tree) -> LeanXmssPublicKey {
    LeanXmssPublicKey::from_bytes(&testkey::pubkey_bytes(tree.pubkey()))
}

/// A duty signed and verified, a block with its reveal; then a flipped bit, a wrong leaf, `BeginAgain` once, twice,
/// with another R0, and a second message at a leaf the transcript holds.
#[test]
fn sign_end_to_end_and_the_wrong_answers() {
    let (dir, b, tree) = setup("sign");
    let mut c = client(&b);
    let first = sign(&mut c, &tree, 0, ATTEST, &body(0)).unwrap();
    assert_eq!(first.e, 0);
    assert!(first.reveal.is_none());
    assert!(lean_xmss::verify(&pk(&tree), &first.m, &LeanXmssSignature::from_bytes(&first.signature)));
    let text = transcript(&dir);
    assert!(text.starts_with(&format!("MSG 0 {}\nSIG 0 {} ", solo_host::hex(&first.m), solo_host::hex(&first.m))), "{text}");
    let block = sign(&mut c, &tree, 0, BLOCK, &block_body(5)).unwrap();
    assert_eq!((block.e, block.reveal.is_some()), (1, true));
    assert_eq!(transcript(&dir).lines().count(), 4);

    lock(&b).scripted(FINISH, 2, Answer::Corrupt);
    let err = sign(&mut c, &tree, 0, ATTEST, &body(1)).unwrap_err();
    assert!(matches!(err, Error::Board(_)) && err.to_string().contains("verify"), "{err}");
    assert!(!transcript(&dir).contains("SIG 2 ") && transcript(&dir).contains("MSG 2 "));

    lock(&b).scripted(FINISH, 3, Answer::SignAt(9));
    let err = sign(&mut c, &tree, 0, ATTEST, &body(2)).unwrap_err();
    assert!(err.to_string().contains("leaf 9, not 3"), "{err}");
    assert!(!transcript(&dir).contains("SIG 3 "));

    lock(&b).scripted(FINISH, 4, Answer::Refuse(Refusal::BeginAgain));
    assert_eq!(sign(&mut c, &tree, 0, ATTEST, &body(3)).unwrap().e, 4);
    lock(&b).scripted(FINISH, 6, Answer::Refuse(Refusal::BeginAgain));
    lock(&b).scripted(FINISH, 7, Answer::Refuse(Refusal::BeginAgain));
    let err = sign(&mut c, &tree, 0, ATTEST, &body(4)).unwrap_err();
    assert!(matches!(err, Error::Bad(_)) && err.to_string().contains("twice"), "nothing opened or signed wrongly: {err}");

    lock(&b).scripted(FINISH, 8, Answer::Refuse(Refusal::BeginAgain));
    lock(&b).scripted(BEGIN, 9, Answer::Begun { leaf: Some(77), r0: Some([9; 20]), m: None });
    let err = sign(&mut c, &tree, 0, ATTEST, &body(4)).unwrap_err();
    assert!(err.to_string().contains("another (R0, M)"), "{err}");
    assert!(!transcript(&dir).contains("SIG 5 ") && transcript(&dir).contains("MSG 77 "), "the other entry's message is kept");

    let finishes = lock(&b).counts[FINISH as usize];
    lock(&b).scripted(BEGIN, 10, Answer::Begun { leaf: None, r0: None, m: Some([0u8; 40]) });
    let err = sign(&mut c, &tree, 0, ATTEST, &body(6)).unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err}");
    assert_eq!(lock(&b).counts[FINISH as usize], finishes, "no FINISH sent");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A cached `SIGNED` reply to `BEGIN` is checked with the transcript's M and leaves one `SIG` line; in the same
/// process and with a new `Client`. With an empty transcript: not checked.
#[test]
fn a_cached_signature_is_checked_with_the_transcripts_message() {
    let (dir, b, tree) = setup("cached");
    let mut c = client(&b);
    let first = sign(&mut c, &tree, 0, ATTEST, &body(0)).unwrap();
    assert_eq!(sign(&mut c, &tree, 0, ATTEST, &body(0)).unwrap(), first);
    let mut fresh = client(&b);
    assert_eq!(sign(&mut fresh, &tree, 0, ATTEST, &body(0)).unwrap(), first);
    let text = transcript(&dir);
    assert_eq!((text.matches("MSG ").count(), text.matches("SIG ").count()), (1, 1));
    std::fs::remove_file(dir.join(testkey::TRANSCRIPT)).unwrap();
    let err = sign(&mut fresh, &tree, 0, ATTEST, &body(0)).unwrap_err();
    assert!(matches!(err, Error::Unchecked(_)), "{err}");
    assert!(err.to_string().contains("not checked"), "{err}");
    assert!(!dir.join(testkey::TRANSCRIPT).exists(), "append nothing");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A transcript line that doesn't parse, or a last line without its newline, stops `sign` before any `BEGIN`. A line the
/// disk has no room for leaves no such rest: the file stays as it was, and the same request then gives the signature.
#[test]
fn a_bad_transcript_line_stops_before_begin() {
    if let Some(dir) = std::env::var_os("FULL_DISK") {
        let dir = Path::new(&dir);
        let mut held = Transcript::open(dir).unwrap();
        held.ready().unwrap();
        let path = dir.join(testkey::TRANSCRIPT);
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if text.starts_with("MSG ") {
            let first = text.lines().next().unwrap();
            let mut words = first.split(' ');
            let e: u32 = words.nth(1).unwrap().parse().unwrap();
            let m: [u8; 40] = solo_host::unhex(words.next().unwrap()).unwrap().try_into().unwrap();
            let err = held.record_sig(e, &m, &[7; solo_api::SIG_LEN]).unwrap_err();
            assert!(err.to_string().contains("nothing was added"), "{err}");
        } else {
            let m = [3u8; 40];
            let err = held.record_sig(0, &m, &[7; solo_api::SIG_LEN]).unwrap_err();
            assert!(err.to_string().contains("nothing was added"), "{err}");
            held.record_msg(0, &m).expect("a short MSG still fits");
        }
        return;
    }
    let (dir, b, tree) = setup("lines");
    let mut c = client(&b);
    in_a_full_disk("a_bad_transcript_line_stops_before_begin", &dir);
    let after_empty = transcript(&dir);
    assert!(after_empty.starts_with("MSG 0 ") && after_empty.lines().count() == 1, "{after_empty}");
    std::fs::remove_file(dir.join(testkey::TRANSCRIPT)).unwrap();
    std::fs::write(dir.join(testkey::TRANSCRIPT), "garbage\n").unwrap();
    let err = sign(&mut c, &tree, 0, ATTEST, &body(0)).unwrap_err();
    assert!(err.to_string().contains("line 1 doesn't parse: garbage"), "{err}");
    std::fs::write(dir.join(testkey::TRANSCRIPT), format!("MSG 0 {}", solo_host::hex(&[3u8; 40]))).unwrap();
    let err = sign(&mut c, &tree, 0, ATTEST, &body(0)).unwrap_err();
    assert!(err.to_string().contains("lacks its newline: MSG 0 03"), "{err}");
    assert_eq!(lock(&b).counts[BEGIN as usize], 0);
    std::fs::remove_file(dir.join(testkey::TRANSCRIPT)).unwrap();
    let signed = sign(&mut c, &tree, 0, ATTEST, &body(0)).unwrap();
    // As the full disk left it: the message is there, its signature isn't.
    let text = transcript(&dir);
    let (msg, sig) = text.split_once('\n').unwrap();
    assert!(msg.starts_with("MSG ") && sig.starts_with("SIG "), "{text}");
    std::fs::write(dir.join(testkey::TRANSCRIPT), format!("{msg}\n")).unwrap();
    in_a_full_disk("a_bad_transcript_line_stops_before_begin", &dir);
    assert_eq!(transcript(&dir), format!("{msg}\n"));
    let again = sign(&mut c, &tree, 0, ATTEST, &body(0)).unwrap();
    assert_eq!((again.e, again.signature), (signed.e, signed.signature));
    assert_eq!(transcript(&dir), text);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// On `WrongPath` with nothing to retry, the refusal stands; with an open entry, its leaf is tried and signs.
#[test]
fn wrong_path_is_retried_once_each_way() {
    let (dir, b, tree) = setup("path");
    let mut c = client(&b);
    lock(&b).scripted(BEGIN, 0, Answer::Refuse(Refusal::WrongPath));
    let err = sign(&mut c, &tree, 0, ATTEST, &body(0)).unwrap_err();
    assert!(matches!(err, Error::Link(solo_host::link::Error::Refused(Refusal::WrongPath))), "{err}");
    assert_eq!(lock(&b).counts[BEGIN as usize], 1, "nothing to retry");
    lock(&b).scripted(FINISH, 0, Answer::Refuse(Refusal::Busy));
    assert!(matches!(sign(&mut c, &tree, 0, ATTEST, &body(1)).unwrap_err(), Error::Link(solo_host::link::Error::Refused(Refusal::Busy))));
    assert!(transcript(&dir).contains("MSG 0 "));
    lock(&b).scripted(BEGIN, 2, Answer::Refuse(Refusal::WrongPath));
    let signed = sign(&mut c, &tree, 0, ATTEST, &body(1)).unwrap();
    assert_eq!((signed.e, lock(&b).counts[BEGIN as usize]), (0, 4));
    assert!(transcript(&dir).contains("SIG 0 "));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `KEY_STATUS` carries the board's leaf range, whatever the fake was given at b = 10.
#[test]
fn key_status_carries_the_boards_leaf_range() {
    let (dir, b, tree) = setup("range");
    lock(&b).keyed.as_mut().unwrap().range = solo_api::records::LeafRange { lo: 5, hi: 700 };
    let mut c = client(&b);
    let status = solo_host::sign::key_status(&mut c, &tree, 0).unwrap();
    assert_eq!(status.range, solo_api::records::LeafRange { lo: 5, hi: 700 });
    assert_eq!(solo_host::sign::leaves_left(&status), 695, "next_leaf 0 is below the range: its leaves don't count");
    assert_eq!(solo_host::sign::leaves_left(&KeyStatus { next_leaf: 600, ..status }), 100);
    assert_eq!(solo_host::sign::leaves_left(&KeyStatus { next_leaf: 700, ..status }), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Opens the transcript again after its holder was dropped. Another test of this program starts a process, and between fork
/// and exec that child has a copy of every open file, the dropped lock too. No event tells when it is gone, so this tries
/// again, for 2 s at most.
fn reopened(dir: &Path) -> Transcript {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match Transcript::open(dir) {
            Err(e) if e.to_string().contains("another solo-host or router uses this key directory") && std::time::Instant::now() < end => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            opened => return opened.expect("the lock is free after the holder is dropped"),
        }
    }
}

/// One held transcript over several duties: the same duty, a second message, the lock, a file changed from outside,
/// and a sync that failed.
#[test]
fn a_held_transcript_watches_the_file() {
    let (dir, b, tree) = setup("held");
    let mut c = client(&b);
    let mut held = Transcript::open(&dir).unwrap();
    let first = sign_seen(&mut c, &tree, &mut held, 0, ATTEST, &body(0), &mut Seen::default()).unwrap();
    let again = sign_seen(&mut c, &tree, &mut held, 0, ATTEST, &body(0), &mut Seen::default()).unwrap();
    assert_eq!(again, first);
    assert_eq!(transcript(&dir).lines().count(), 2, "the same duty, no new line");

    let finishes = lock(&b).counts[FINISH as usize];
    let begins_now = lock(&b).counts[BEGIN as usize];
    lock(&b).scripted(BEGIN, begins_now, Answer::Begun { leaf: Some(0), r0: None, m: Some([0u8; 40]) });
    let err = sign_seen(&mut c, &tree, &mut held, 0, ATTEST, &body(1), &mut Seen::default()).unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err}");
    assert_eq!(lock(&b).counts[FINISH as usize], finishes, "no FINISH sent");

    let refused = Transcript::open(&dir).err().expect("a second open is refused");
    assert!(refused.to_string().contains("another solo-host or router uses this key directory"), "{refused}");
    drop(held);
    let mut held = reopened(&dir);
    held.ready().unwrap();
    let begins = lock(&b).counts[BEGIN as usize];
    let mut extra = std::fs::OpenOptions::new().append(true).open(dir.join(testkey::TRANSCRIPT)).unwrap();
    extra.write_all(b"MSG 99 00\n").unwrap();
    extra.sync_all().unwrap();
    let err = sign_seen(&mut c, &tree, &mut held, 0, ATTEST, &body(2), &mut Seen::default()).unwrap_err();
    assert!(err.to_string().contains("changed from outside"), "{err}");
    assert_eq!(lock(&b).counts[BEGIN as usize], begins, "refuses before BEGIN");

    drop(held);
    std::fs::write(dir.join(testkey::TRANSCRIPT), transcript(&dir).lines().filter(|l| !l.starts_with("MSG 99 ")).collect::<Vec<_>>().join("\n") + "\n").unwrap();
    let mut held = reopened(&dir);
    held.ready().unwrap();
    let begins = lock(&b).counts[BEGIN as usize];
    std::fs::remove_file(dir.join(testkey::TRANSCRIPT)).unwrap();
    let err = sign_seen(&mut c, &tree, &mut held, 0, ATTEST, &body(2), &mut Seen::default()).unwrap_err();
    assert!(err.to_string().contains("changed from outside"), "{err}");
    assert_eq!(lock(&b).counts[BEGIN as usize], begins, "deleted: refuses before BEGIN");

    drop(held);
    let mut held = reopened(&dir);
    held.ready().unwrap();
    extra = std::fs::OpenOptions::new().create(true).append(true).open(dir.join(testkey::TRANSCRIPT)).unwrap();
    extra.write_all(format!("MSG 1 {}\n", solo_host::hex(&[4u8; 40])).as_bytes()).unwrap();
    extra.sync_all().unwrap();
    let err = held.record_msg(2, &[5u8; 40]).unwrap_err();
    assert!(err.to_string().contains("changed from outside"), "{err}");

    drop(held);
    std::fs::remove_file(dir.join(testkey::TRANSCRIPT)).ok();
    let mut held = reopened(&dir);
    held.ready().unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();
    let err = held.record_msg(0, &[6u8; 40]).unwrap_err();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(err, Error::Bad(_)), "{err}");
    held.record_msg(0, &[6u8; 40]).unwrap();
    assert_eq!(transcript(&dir).lines().count(), 1, "the failed sync didn't double the line");
    std::fs::remove_dir_all(&dir).unwrap();
}
