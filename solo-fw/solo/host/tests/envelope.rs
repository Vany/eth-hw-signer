//! `block` then `envelope` against the fake board; without `last-block.bin`.
mod common;

use std::path::PathBuf;

use common::*;
use solo_api::records::{ForkEntry, Schedule};
use solo_api::wire::{BEGIN, BLOCK_BODY};
use solo_api::MAX_FORKS;
use solo_host::duty;
use solo_host::link::Client;
use solo_host::testkey::{self, Tree};

fn client(b: &Shared) -> Client<FakePort> {
    Client::new(FakePort::new(b.clone())).expect("the fake answers INFO")
}

fn setup(tag: &str) -> (PathBuf, Shared, Tree) {
    let dir = scratch(tag);
    testkey::keygen(&dir, tag, 10, 0..=4095).unwrap();
    let b = board(&info_text());
    keyed(&b, &dir);
    // Genesis 32 slots per epoch, then 48: slot 64 is epoch 1, not 64/32.
    lock(&b).forks = vec![
        ForkEntry { epoch: 0, version: [0, 0, 0, 1], slot_ms: 12_000, slots_per_epoch: 32, pq: true },
        ForkEntry { epoch: 1, version: [0, 0, 0, 2], slot_ms: 12_000, slots_per_epoch: 48, pq: false },
    ];
    let tree = Tree::open(&dir).unwrap();
    (dir, b, tree)
}

/// A block writes `last-block.bin`; the envelope of that header signs.
#[test]
fn a_block_then_its_envelope_signs() {
    let (dir, b, tree) = setup("envelope");
    let mut c = client(&b);
    let root = duty::slot_root(1, 64);
    let (old_mix, nodes) = duty::made_up_mix_and_nodes(&root);
    let body = duty::block_body(64, &root, &old_mix, &nodes, &tree.upper(64).unwrap());
    let (signed, written) = duty::sign_block(&mut c, &tree, 0, &body).unwrap();
    written.expect("last-block.bin written");
    assert!(dir.join(duty::LAST_BLOCK).is_file(), "sign_block wrote last-block.bin");
    let header = duty::read_last_block(&dir).unwrap();
    assert_eq!(&header[..48], &body[..48], "slot, proposer and parent are the body's");
    let reveal = signed.reveal.expect("a block's reveal");
    let want = duty::block_header(&body, &reveal, 1).unwrap();
    assert_eq!(header, want, "the header with the state root at epoch 1");
    assert_ne!(&header[48..80], &body[48..80], "bytes 48..80 are the state root, not the old mix");
    assert_eq!(header.len(), 112);
    let (envelope, paid) = duty::sign_envelope(&mut c, &tree, 0, None, None).unwrap();
    assert_eq!((envelope.e, paid), (1, [0x11; 20]));
    assert!(envelope.reveal.is_none());
    let sent = || lock(&b).begins.last().expect("a BEGIN").clone();
    assert_eq!(sent(), (4, duty::envelope_body(&header, &[0x11; 20], &duty::slot_root(4, 64)).to_vec()), "the board's address, the slot's root");
    duty::sign_envelope(&mut c, &tree, 0, Some([0x22; 20]), Some([0x33; 32])).unwrap();
    assert_eq!(sent(), (4, duty::envelope_body(&header, &[0x22; 20], &[0x33; 32]).to_vec()), "the address and root given");
    assert_eq!((sent().1[..112].to_vec(), sent().1[112..132].to_vec()), (header.to_vec(), vec![0x22; 20]));
    let body = |root| duty::envelope_body(&header, &[0x22; 20], &[root; 32]);
    assert!((132..292).step_by(32).all(|at| body(0x33)[at..at + 32] != body(0x34)[at..at + 32]), "every other field is from the root");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Without `last-block.bin` the host says to sign a block first.
#[test]
fn envelope_without_a_block_says_to_sign_a_block_first() {
    let (dir, b, tree) = setup("envelope-none");
    let err = duty::sign_envelope(&mut client(&b), &tree, 0, None, None).unwrap_err();
    assert!(err.to_string().contains("sign a block first"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A directory where `last-block.bin.tmp` is a directory: the signature, and a write error.
#[test]
fn a_block_whose_file_cannot_be_written_still_signs() {
    let (dir, b, tree) = setup("envelope-tmp");
    std::fs::create_dir(dir.join("last-block.bin.tmp")).unwrap();
    let mut c = client(&b);
    let root = duty::slot_root(1, 64);
    let (old_mix, nodes) = duty::made_up_mix_and_nodes(&root);
    let body = duty::block_body(64, &root, &old_mix, &nodes, &tree.upper(64).unwrap());
    let (signed, written) = duty::sign_block(&mut c, &tree, 0, &body).unwrap();
    assert!(signed.reveal.is_some());
    assert!(written.is_err(), "the write failed");
    assert!(!dir.join(duty::LAST_BLOCK).is_file());
    std::fs::remove_dir_all(&dir).unwrap();
}

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
}

fn array32(s: &str) -> [u8; 32] {
    hex(s).try_into().unwrap()
}

const UPPER_AT: usize = 8 + 8 + 32 + 32 + 6 * 32;
const NODES_AT: usize = UPPER_AT + 22 * 40;

/// A `block_state.txt` line as a 1952-byte body (880 zero sibling bytes) and the zero-reveal state root.
fn block_state_lines() -> Vec<(Vec<u8>, [u8; 32])> {
    let mut out = Vec::new();
    for line in include_str!("../../../parts/duty/testdata/block_state.txt").lines().filter(|l| l.starts_with("BLOCKSTATE ")) {
        let f: Vec<&str> = line.split(' ').collect();
        let part = hex(f[2]);
        assert_eq!(part.len(), 1072);
        let mut body = vec![0u8; BLOCK_BODY];
        body[..UPPER_AT].copy_from_slice(&part[..UPPER_AT]);
        body[NODES_AT..].copy_from_slice(&part[UPPER_AT..]);
        out.push((body, array32(f[7])));
    }
    out
}

fn schedule_spe(slots_per_epoch: u32, slot_ms: u32) -> Schedule {
    let mut s = Schedule { entries: [None; MAX_FORKS] };
    s.entries[0] = Some(ForkEntry { epoch: 0, version: [0, 0, 0, 1], slot_ms, slots_per_epoch, pq: true });
    s
}

/// The zero-reveal check on the eight `block_state.txt` lines.
#[test]
fn a_zero_reveal_fold_matches_the_file_and_fails_when_a_node_or_the_epoch_differs() {
    let lines = block_state_lines();
    assert_eq!(lines.len(), 8);
    let schedule = schedule_spe(32, 12_000);
    // One slot per epoch: the mix index is the slot, not slot/32, for every line whose slot isn't 0.
    let other = schedule_spe(1, 96_000);
    for (body, zero_state) in &lines {
        assert_eq!(duty::zero_reveal_matches(body, &schedule, zero_state), Ok(true));
        let mut changed = body.clone();
        changed[NODES_AT] ^= 1;
        assert_eq!(duty::zero_reveal_matches(&changed, &schedule, zero_state), Ok(false));
        assert!(duty::zero_reveal_matches(&body[..body.len() - 1], &schedule, zero_state).is_err());
        let slot = u64::from_le_bytes(body[..8].try_into().unwrap());
        let epoch = solo_duty::epoch_of(&schedule, slot).unwrap();
        let other_epoch = solo_duty::epoch_of(&other, slot).unwrap();
        assert_ne!(epoch % 65_536, other_epoch % 65_536);
        assert_eq!(duty::zero_reveal_matches(body, &other, zero_state), Ok(false), "slot {slot}");
    }
}

/// `sign_block` when `KEYS` fails: an error, no `BEGIN`, no file.
#[test]
fn sign_block_when_keys_fails_signs_nothing() {
    let (dir, b, tree) = setup("envelope-keys");
    lock(&b).forks.clear();
    let mut c = client(&b);
    let root = duty::slot_root(1, 64);
    let (old_mix, nodes) = duty::made_up_mix_and_nodes(&root);
    let body = duty::block_body(64, &root, &old_mix, &nodes, &tree.upper(64).unwrap());
    let err = duty::sign_block(&mut c, &tree, 0, &body).unwrap_err();
    assert!(err.to_string().contains("nothing was signed"), "{err}");
    assert_eq!(lock(&b).counts[BEGIN as usize], 0, "no BEGIN");
    assert!(!dir.join(duty::LAST_BLOCK).is_file());
    std::fs::remove_dir_all(&dir).unwrap();
}
