//! `pop` and `pop-check` on the fake board.
mod common;

use std::path::PathBuf;

use common::*;
use solo_api::seams::Duties;
use solo_duty::IzarDuties;
use solo_host::link::Client;
use solo_host::pop::{self, REQUEST_LEN};
use solo_host::testkey::{self, Tree};

const CHAIN: u64 = 0x534F_4C4F;
const THRESHOLD: u16 = 32;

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

fn bls_in_tree(tree: &Tree) -> [u8; 48] {
    for n in 0..20_000u32 {
        let mut bls = [0u8; 48];
        bls[44..].copy_from_slice(&n.to_be_bytes());
        let m = IzarDuties.pop_message(CHAIN, &bls, tree.pubkey());
        if IzarDuties.occasional_leaf(&m, &[]).is_some_and(|e| e < 1024) {
            return bls;
        }
    }
    panic!("no BLS key whose occasional leaf lies in the b = 10 tree");
}

#[test]
fn pop_writes_a_file_pop_check_accepts() {
    let (dir, b, tree) = setup("pop");
    let bls = bls_in_tree(&tree);
    let out = dir.join("request.bin");
    let mut c = client(&b);
    let bytes = pop::pop(&mut c, &tree, 0, CHAIN, bls, THRESHOLD, &out).unwrap();
    assert_eq!(bytes.len(), REQUEST_LEN);
    pop::pop_check(&out, &tree, CHAIN, bls, THRESHOLD).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn pop_check_names_each_changed_field() {
    let (dir, b, tree) = setup("popcheck");
    let bls = bls_in_tree(&tree);
    let out = dir.join("request.bin");
    pop::pop(&mut client(&b), &tree, 0, CHAIN, bls, THRESHOLD, &out).unwrap();
    let good = std::fs::read(&out).unwrap();
    let named = |bytes: Vec<u8>, field: &str| {
        let path = dir.join("bad.bin");
        std::fs::write(&path, bytes).unwrap();
        let err = pop::pop_check(&path, &tree, CHAIN, bls, THRESHOLD).unwrap_err().to_string();
        assert!(err.contains(field), "{field}: {err}");
    };
    let mut bad = good.clone();
    bad[0] ^= 1;
    named(bad, "BLS");
    let mut bad = good.clone();
    bad[48] ^= 1;
    named(bad, "P");
    let mut bad = good.clone();
    bad[68] ^= 1;
    named(bad, "root");
    let mut bad = good.clone();
    bad[88] ^= 1;
    named(bad, "VRF");
    let mut bad = good.clone();
    bad[129] ^= 1;
    named(bad, "threshold");
    let mut bad = good.clone();
    bad[130] ^= 1;
    let path = dir.join("badsig.bin");
    std::fs::write(&path, bad).unwrap();
    let err = pop::pop_check(&path, &tree, CHAIN, bls, THRESHOLD).unwrap_err().to_string();
    assert!(err.contains("proof"), "{err}");
    let err = pop::pop_check(&out, &tree, CHAIN + 1, bls, THRESHOLD).unwrap_err().to_string();
    assert!(err.contains("proof"), "{err}");
    let path = dir.join("short.bin");
    std::fs::write(&path, &good[..good.len() - 1]).unwrap();
    let err = pop::pop_check(&path, &tree, CHAIN, bls, THRESHOLD).unwrap_err().to_string();
    assert!(err.contains("bytes"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_restart_in_mid_search_and_a_search_picked_up() {
    let (dir, b, tree) = setup("poprestart");
    let bls = bls_in_tree(&tree);
    let mut c = client(&b);
    // Start a search: KEY_STATUS, POP NoOpenEntry, the order, one WORKING.
    let status = solo_host::sign::key_status(&mut c, &tree, 0).unwrap();
    let m = IzarDuties.pop_message(CHAIN, &bls, tree.pubkey());
    let e = IzarDuties.occasional_leaf(&m, &status.occasional[..0]).unwrap();
    let (leaf, path) = tree.path(e).unwrap();
    solo_host::admin::send(&mut c, &solo_api::wire::Act::Pop { key: 0, s_in: status.s_in, chain_id: CHAIN, bls, leaf, path }).unwrap();
    assert!(lock(&b).keyed.as_ref().unwrap().pop.as_ref().is_some_and(|(_, _, sig)| sig.is_none()), "still WORKING");
    let admin_before = lock(&b).counts[usize::from(solo_api::wire::ADMIN)];
    // Picked up without a second order.
    let out = dir.join("picked.bin");
    pop::pop(&mut c, &tree, 0, CHAIN, bls, THRESHOLD, &out).unwrap();
    assert_eq!(lock(&b).counts[usize::from(solo_api::wire::ADMIN)], admin_before);
    assert_eq!(lock(&b).keyed.as_ref().unwrap().occasional_len, 1);
    let transcript = std::fs::read_to_string(dir.join("transcript.txt")).unwrap();
    assert!(transcript.lines().any(|l| l.starts_with("SIG ")), "{transcript}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn another_bls_on_the_same_key_writes_a_second_file() {
    let _one = one_at_a_time();
    let (dir, b, tree) = setup("popbls");
    let a = bls_in_tree(&tree);
    let out_a = dir.join("a.bin");
    pop::pop(&mut client(&b), &tree, 0, CHAIN, a, THRESHOLD, &out_a).unwrap();
    pop::pop_check(&out_a, &tree, CHAIN, a, THRESHOLD).unwrap();
    let history = lock(&b).keyed.as_ref().unwrap().occasional[..1].to_vec();
    let mut other = None;
    for n in 0..20_000u32 {
        let mut bls = [0u8; 48];
        bls[44..].copy_from_slice(&n.to_be_bytes());
        if bls == a {
            continue;
        }
        let m = IzarDuties.pop_message(CHAIN, &bls, tree.pubkey());
        if IzarDuties.occasional_leaf(&m, &history).is_some_and(|e| e < 1024) {
            other = Some(bls);
            break;
        }
    }
    let other = other.expect("another BLS key");
    let out_b = dir.join("b.bin");
    pop::pop(&mut client(&b), &tree, 0, CHAIN, other, THRESHOLD, &out_b).unwrap();
    pop::pop_check(&out_b, &tree, CHAIN, other, THRESHOLD).unwrap();
    assert_eq!(lock(&b).keyed.as_ref().unwrap().occasional_len, 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_board_that_restarts_in_mid_search() {
    let (dir, b, tree) = setup("popcut");
    let bls = bls_in_tree(&tree);
    let mut c = client(&b);
    let status = solo_host::sign::key_status(&mut c, &tree, 0).unwrap();
    let m = IzarDuties.pop_message(CHAIN, &bls, tree.pubkey());
    let e = IzarDuties.occasional_leaf(&m, &[]).unwrap();
    let (leaf, path) = tree.path(e).unwrap();
    solo_host::admin::send(&mut c, &solo_api::wire::Act::Pop { key: 0, s_in: status.s_in, chain_id: CHAIN, bls, leaf, path }).unwrap();
    assert_eq!(c.call(solo_api::wire::POP, &[0]).unwrap()[0], solo_api::wire::WORKING);
    c.call(solo_api::wire::RESET, &[]).unwrap();
    // A new `pop` after the restart finds no job and takes the next leaf: the first try is spent.
    let out = dir.join("again.bin");
    pop::pop(&mut c, &tree, 0, CHAIN, bls, THRESHOLD, &out).unwrap();
    assert_eq!(lock(&b).keyed.as_ref().unwrap().occasional_len, 2);
    // Fresh board: first POP NoOpenEntry is step 2, then the order, then POP NoOpenEntry.
    let (dir2, b2, tree2) = setup("popspent");
    let bls2 = bls_in_tree(&tree2);
    lock(&b2).scripted(solo_api::wire::POP, 1, Answer::Refuse(solo_api::Refusal::NoOpenEntry));
    let err = pop::pop(&mut client(&b2), &tree2, 0, CHAIN, bls2, THRESHOLD, &dir2.join("out.bin")).unwrap_err().to_string();
    assert!(err.contains("spent") && err.contains("3 left"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_dir_all(&dir2).unwrap();
}

#[test]
fn a_busy_pop_in_mid_search_is_waited_out() {
    let (dir, b, tree) = setup("popbusy");
    let bls = bls_in_tree(&tree);
    lock(&b).scripted(solo_api::wire::POP, 2, Answer::Refuse(solo_api::Refusal::Busy));
    let out = dir.join("request.bin");
    pop::pop(&mut client(&b), &tree, 0, CHAIN, bls, THRESHOLD, &out).unwrap();
    pop::pop_check(&out, &tree, CHAIN, bls, THRESHOLD).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_self_check_failed_pop_says_the_try_is_spent_and_three_left() {
    let (dir, b, tree) = setup("popself");
    let bls = bls_in_tree(&tree);
    lock(&b).scripted(solo_api::wire::POP, 1, Answer::Refuse(solo_api::Refusal::SelfCheckFailed));
    let err = pop::pop(&mut client(&b), &tree, 0, CHAIN, bls, THRESHOLD, &dir.join("out.bin")).unwrap_err().to_string();
    assert!(err.contains("spent") && err.contains("3 left"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_fake_drops_its_job_after_the_first_working() {
    let (dir, b, tree) = setup("popdrop");
    let bls = bls_in_tree(&tree);
    lock(&b).keyed.as_mut().unwrap().pop_drop_after_working = true;
    let err = pop::pop(&mut client(&b), &tree, 0, CHAIN, bls, THRESHOLD, &dir.join("out.bin")).unwrap_err().to_string();
    assert!(err.contains("spent") && err.contains("3 left"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A file that exists isn't written over; one the disk has no room for is taken back, so the same command can run again.
#[test]
fn out_that_exists_stops_before_the_port() {
    let _one = one_at_a_time();
    if let Some(dir) = std::env::var_os("FULL_DISK") {
        let err = pop::write_request(&PathBuf::from(dir).join("full.bin"), &[7; REQUEST_LEN]).unwrap_err().to_string();
        assert!(err.contains("not written: fix that, then send the same command again"), "{err}");
        return;
    }
    let dir = scratch("popout");
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("exists.bin");
    std::fs::write(&out, b"x").unwrap();
    let text = said(&format!(
        "pop --key 0 --dir {} --chain-id 1 --bls {} --threshold 32 --out {}",
        dir.display(),
        "00".repeat(48),
        out.display()
    ));
    assert!(text.contains("exists"), "{text}");
    assert!(!text.contains("/nonexistent/port"), "{text}");
    in_a_full_disk("out_that_exists_stops_before_the_port", &dir);
    assert!(!dir.join("full.bin").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn threshold_and_bls_are_refused_before_the_port() {
    let _one = one_at_a_time();
    let dir = scratch("popargs");
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("out.bin");
    let refused = |extra: &str, want: &str| {
        let text = said(&format!("pop --key 0 --dir {} --chain-id 1 {extra} --out {}", dir.display(), out.display()));
        assert!(text.contains(want), "{extra}: {text}");
        assert!(!text.contains("/nonexistent/port"), "{extra}: {text}");
    };
    refused(&format!("--bls {} --threshold 31", "00".repeat(48)), "32 to 8192");
    refused(&format!("--bls {} --threshold 8193", "00".repeat(48)), "32 to 8192");
    refused(&format!("--bls {} --threshold 32", "00".repeat(47)), "48 bytes");
    std::fs::remove_dir_all(&dir).unwrap();
}
