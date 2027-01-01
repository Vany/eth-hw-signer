//! The public test tree against upstream: leaf hashes, paths, the upper VRF siblings, keygen's refusals; the import
//! act's bytes on the fake board.
mod common;

use std::fs::OpenOptions;
use std::os::unix::fs::FileExt;

use common::{FakePort, board, info_text, lock, said, scratch, stops_before_the_board};
use lean_vrf::{VrfKey, VrfProof, verify_vrf_proof};
use lean_xmss::internals::{self};
use lean_xmss::{LeanXmssExpandedSecretKey, Message};
use solo_host::link::Client;
use solo_host::testkey::{self, Tree};
use solo_api::records::LeafRange;
use solo_api::wire::Fee;
use solo_api::{N, GENERAL_START};

fn message() -> Message {
    core::array::from_fn(|i| (i * 3 + 1) as u8)
}

/// For leaves 0, 1, 511 and 1023 the tree's leaf hash and path are the upstream signature's; a corrupted node makes
/// `path` fail.
#[test]
fn paths_equal_upstream_signatures_and_a_corrupted_node_fails() {
    let dir = scratch("tree");
    testkey::keygen(&dir, "tree test", 10, 0..=4095).unwrap();
    let tree = Tree::open(&dir).unwrap();
    let sk = LeanXmssExpandedSecretKey::pruned(&testkey::seed("tree test", 10), 10).unwrap();
    let pk = sk.public_key();
    assert_eq!((tree.b(), tree.name(), tree.vrf_slots().to_owned()), (10, "tree test", 0..=4095u32));
    assert_eq!(testkey::pubkey_bytes(tree.pubkey()), pk.to_bytes());
    for e in [0u32, 1, 511, 1023] {
        let sig = lean_xmss::sign(&sk, &message(), e);
        let (leaf, path) = tree.path(e).unwrap();
        assert_eq!(&path, internals::sig_path(&sig), "leaf {e}");
        let recovered = internals::wots_leaf(
            internals::pk_public_param(&pk),
            internals::pk_root(&pk),
            e,
            &message(),
            internals::sig_randomizer(&sig),
            internals::sig_chain_values(&sig),
        );
        assert_eq!(Some(leaf), recovered, "leaf {e}");
    }
    assert!(tree.path(1024).is_err());
    assert!(tree.import_act(0, 1, Some(9), None).is_err(), "leaf ranges need b >= 21");
    let file = OpenOptions::new().read(true).write(true).open(dir.join("tree.bin")).unwrap();
    // Level 3 of a tree of 2^10 leaves starts after its 1024 + 512 + 256 nodes below.
    let sibling = (1024 + 512 + 256) + ((511usize >> 3) ^ 1);
    let mut bytes = [0u8; N];
    file.read_exact_at(&mut bytes, (sibling * N) as u64).unwrap();
    bytes[0] ^= 1;
    file.write_all_at(&bytes, (sibling * N) as u64).unwrap();
    assert!(tree.path(511).is_err(), "a corrupted sibling fails");
    assert!(tree.path(0).is_ok(), "another leaf's path doesn't cross it");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `upper` with the lowest ten levels of upstream's proof verifies under the root; the 22 are shared by a batch and
/// differ between batches; a slot outside the range is refused.
#[test]
fn upper_siblings_complete_upstream_proofs() {
    let dir = scratch("upper");
    testkey::keygen(&dir, "upper", 10, 1024..=3071).unwrap();
    let tree = Tree::open(&dir).unwrap();
    let key = VrfKey::pruned(testkey::vrf_seed("upper"), 1024..=3071).unwrap();
    let root = key.root();
    assert_eq!(&root, tree.vrf_root());
    for slot in [1024u32, 2047, 2048, 3071] {
        let proof = key.proof(slot).unwrap();
        let mut whole: VrfProof = [[0; 40]; 33];
        whole[..11].copy_from_slice(&proof[..11]);
        whole[11..].copy_from_slice(&tree.upper(slot).unwrap());
        assert!(verify_vrf_proof(&root, u64::from(slot), &whole), "slot {slot}");
        let other = if slot < 2048 { 2048 } else { 1024 };
        whole[11..].copy_from_slice(&tree.upper(other).unwrap());
        assert!(!verify_vrf_proof(&root, u64::from(slot), &whole), "another batch's upper siblings");
    }
    assert_eq!(tree.upper(1024).unwrap(), tree.upper(2047).unwrap());
    assert_ne!(tree.upper(1024).unwrap(), tree.upper(2048).unwrap());
    assert!(tree.upper(1023).is_err() && tree.upper(3072).is_err() && tree.upper(GENERAL_START).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `keygen` refuses a `b` it doesn't build, a range of partial batches, and a directory with a key or a transcript.
#[test]
fn keygen_refuses_what_it_must() {
    let dir = scratch("keygen");
    let refused = |r: Result<(), testkey::Error>| r.err().unwrap().to_string();
    assert!(refused(testkey::keygen(&dir, "k", 11, 0..=1023)).contains("b 11"));
    assert!(refused(testkey::keygen(&dir, "k", 32, 0..=1023)).contains("b 32"));
    assert!(refused(testkey::keygen(&dir, "k", 10, 1..=1024)).contains("whole batches"));
    assert!(!dir.exists(), "nothing is made before the checks");
    testkey::keygen(&dir, "k", 10, 0..=1023).unwrap();
    assert!(refused(testkey::keygen(&dir, "k", 10, 0..=1023)).contains("key.txt"));
    std::fs::remove_dir_all(&dir).unwrap();
    testkey::keygen(&dir, "k", 10, 0..=1023).unwrap();
    std::fs::remove_file(dir.join("key.txt")).unwrap();
    std::fs::write(dir.join(testkey::TRANSCRIPT), "MSG 0 00\n").unwrap();
    assert!(refused(testkey::keygen(&dir, "k", 10, 0..=1023)).contains("transcript.txt"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// At b = 23 the size is 2446677; one leaf lies unused between two ranges, they end below 2^b, and every one of
/// them fits. b = 21 too; below 21 there is none.
#[test]
fn the_three_ranges_leave_a_leaf_between_them_and_fit() {
    let size = |b: u8| ((1u64 << b) - (1 << 20)) / 3;
    assert_eq!(size(23), 2_446_677);
    for b in [21u8, 22, 23, 24, 25, 26, 32] {
        let ranges = testkey::ranges(b).expect("ranges");
        for (i, r) in ranges.iter().enumerate() {
            assert_eq!(u64::from(r.lo), (1 << 20) + i as u64 * size(b), "b {b}, range {}", i + 1);
            assert_eq!(r.hi, (1 << 20) + (i as u64 + 1) * size(b) - 1, "b {b}, range {}", i + 1);
            assert!(r.fits(b), "b {b}, range {}: {r:?}", i + 1);
            if i > 0 {
                assert_eq!(u64::from(r.lo), ranges[i - 1].hi + 1, "b {b}: a used-up range's floor isn't in range {}", i + 1);
            }
        }
        assert!(ranges[2].hi < 1u64 << b, "b {b}: the last range ends below 2^b");
    }
    assert_eq!(
        testkey::ranges(21),
        Some([LeafRange { lo: 1 << 20, hi: 1398100 }, LeafRange { lo: 1398101, hi: 1747625 }, LeafRange { lo: 1747626, hi: 2097150 }])
    );
    assert_eq!(
        testkey::ranges(23),
        Some([LeafRange { lo: 1 << 20, hi: 3495252 }, LeafRange { lo: 3495253, hi: 5941929 }, LeafRange { lo: 5941930, hi: 8388606 }])
    );
    assert_eq!(testkey::ranges(32).map(|r| r[2]), Some(LeafRange { lo: 2_863_661_056, hi: (1u64 << 32) - 1 }));
    for b in [0u8, 10, 20, 33, 64, 255] {
        assert_eq!(testkey::ranges(b), None, "b {b}");
    }
}

/// `key.txt` names the three ranges; the encoded import act of range 2 carries that range, and its path climbs from
/// the range's `lo` leaf to the root. b = 21 is the smallest tree with ranges, so keygen runs here in full.
#[test]
fn the_import_act_of_range_2_carries_it_and_climbs_from_its_lo() {
    let dir = scratch("import");
    testkey::keygen(&dir, "import", 21, 0..=4095).unwrap();
    let tree = Tree::open(&dir).unwrap();
    let ranges = testkey::ranges(21).unwrap();
    assert_eq!(tree.ranges(), Some(ranges));
    let text = std::fs::read_to_string(dir.join("key.txt")).unwrap();
    for (i, range) in ranges.iter().enumerate() {
        assert!(text.contains(&format!("\nrange {} {} {}\n", i + 1, range.lo, range.hi)), "{text}");
    }
    let sent = solo_host::admin::payload(&[1; 32], &[2; 32], 3, &tree.import_act(0, 2, Some(9), None).unwrap()).unwrap();
    let (b, path) = match solo_api::wire::Admin::read(&sent).expect("the ADMIN payload parses").act {
        solo_api::wire::Act::ImportTestKey { b, range, path, ceiling, .. } => {
            assert_eq!(ceiling, 9);
            assert_eq!(range, ranges[1]);
            (b, path)
        }
        other => panic!("an import act, got {other:?}"),
    };
    assert_eq!(b, 21);
    let (leaf, lo_path) = tree.path(ranges[1].lo).unwrap();
    assert_eq!(path, lo_path, "the path is the range's lo leaf's");
    let root = keccak256::path_fold(leaf, ranges[1].lo as usize, &path, |z, j, children| {
        internals::node(&tree.pubkey().p, z, j as u32, children)
    });
    assert_eq!(root, tree.pubkey().root, "the act's path climbs from lo to the root");
    assert_ne!(path, tree.path(GENERAL_START).unwrap().1, "no longer leaf 2^20's path");
    // With a fee recipient: the act carries it with its time, and the fake board takes the act, which parses back.
    let fee = Fee { address: [0xab; 20], at: 4 };
    let b = board(&info_text());
    solo_host::admin::send(&mut Client::new(FakePort::new(b.clone())).unwrap(), &tree.import_act(0, 2, Some(9), Some(fee)).unwrap()).unwrap();
    let payload = lock(&b).last_admin.clone().unwrap();
    let taken = solo_api::wire::Admin::read(&payload).unwrap();
    assert!(matches!(taken.act, solo_api::wire::Act::ImportTestKey { range, ceiling, fee: Some(f), cold: false, .. } if range == ranges[1] && ceiling == 9 && f == fee));
    assert!(taken.signed_at >= fee.at, "the computer's clock, never before the fee's time");
    // A sleeping copy (§5.3): no ceiling, `cold`, and the same path from the range's `lo`.
    let sleeping = tree.import_act(0, 2, None, None).unwrap();
    assert!(matches!(sleeping, solo_api::wire::Act::ImportTestKey { range, ceiling: 0, cold: true, fee: None, path, .. } if range == ranges[1] && path == lo_path));
    let b = board(&info_text());
    solo_host::admin::send(&mut Client::new(FakePort::new(b.clone())).unwrap(), &sleeping).unwrap();
    let payload = lock(&b).last_admin.clone().unwrap();
    let taken = solo_api::wire::Admin::read(&payload).unwrap();
    assert!(matches!(taken.act, solo_api::wire::Act::ImportTestKey { ceiling: 0, cold: true, range, .. } if range == ranges[1]));
    assert!(matches!(tree.import_act(0, 1, Some(9), None).unwrap(), solo_api::wire::Act::ImportTestKey { range, path, .. } if range.lo == GENERAL_START && path == tree.path(GENERAL_START).unwrap().1));
    assert!(tree.import_act(0, 0, Some(9), None).is_err() && tree.import_act(0, 4, Some(9), None).is_err());
    // A mistyped range must not import range 1.
    let import = format!("import --key 0 --ceiling 9 --dir {}", dir.display());
    stops_before_the_board(&import, "--range=2");
    stops_before_the_board(&format!("{import} --range 2"), "--rnage");
    // `--cold` with `--ceiling`, and `--cold` without `--range`, stop before the port is opened; with `--range` it
    // gets as far as the port.
    let cold = format!("import --key 0 --cold --dir {}", dir.display());
    let text = said(&format!("{cold} --ceiling 9 --range 2"));
    assert!(text.contains("--cold takes no --ceiling: a sleeping copy has none until recover") && !text.contains("/nonexistent/port"), "{text}");
    let text = said(&cold);
    assert!(text.contains("--cold needs --range: the default is range 1, which the first board has, and two boards at one leaf break the key") && !text.contains("/nonexistent/port"), "{text}");
    let text = said(&format!("{} --range 2", cold));
    assert!(text.contains("/nonexistent/port"), "{text}");
    let text = said(&format!("import --key 0 --dir {}", dir.display()));
    assert!(text.contains("--ceiling is needed, with no default") && !text.contains("/nonexistent/port"), "{text}");
    std::fs::remove_dir_all(&dir).unwrap();
}
