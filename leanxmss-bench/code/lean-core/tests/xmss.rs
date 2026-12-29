//! `lean_core::xmss`, the signer's hashes over `keccak_m33`, against upstream `lean_xmss` and `keccak256`.
#[allow(dead_code)]
mod common;
#[path = "common/whole.rs"]
mod whole;

use common::*;
use lean_core::{xmss, Node, B, SEED};
use lean_xmss::internals::{self as up, adrs, digest_input, ADRS_WOTS_PRF, CHAIN_LEN, FRAME, V};

/// Test input, nothing more.
fn bytes<const L: usize>(tag: u32) -> [u8; L] {
    let seed = keccak256::hash(&tag.to_be_bytes());
    core::array::from_fn(|k| seed[k % 32] ^ (k / 32) as u8)
}

/// Upstream's chain starts: `wots::wots_secrets` is private, this is its one line.
fn upstream_starts(p: &Node, e: u32) -> [Node; V] {
    let mut out = [[0; 20]; V];
    keccak256::shake256(&[p, &adrs(ADRS_WOTS_PRF, e, 0, 0), &SEED], out.as_flattened_mut());
    out
}

/// Upstream's first randomizer: `hash::first_randomizer` is private, this is its one line.
fn upstream_r0(sk_prf: &[u8; 32], p: &Node, e: u32, m: &[u8; 40]) -> Node {
    keccak256::truncate(keccak256::hash_secret(&[sk_prf, p, &FRAME, m, &e.to_be_bytes()]))
}

/// What `whole::ours` hands out, made with upstream's functions.
fn upstream_whole(e: u32) -> Vec<u8> {
    let (p, root) = (p(), root());
    let (p_seed, sk_prf) = up::key_values(&SEED, &(0..=(1 << B) - 1));
    let m = whole::message(e);
    let r0 = upstream_r0(&sk_prf, &p, e, &m);
    let mut out = [&p_seed[..], &sk_prf, &r0, &up::message_digest(&r0, &p, &root, e, &m)].concat();
    let starts = upstream_starts(&p, e);
    for position in 0..CHAIN_LEN {
        for (i, start) in starts.iter().enumerate() {
            out.extend_from_slice(&up::chain(&p, e, i, 0, position, *start));
        }
    }
    let ends: [Node; V] = core::array::from_fn(|i| up::chain(&p, e, i, 0, CHAIN_LEN - 1, starts[i]));
    let leaf = up::wots_pk(&p, e, &ends);
    out.extend_from_slice(&leaf);
    let fold = keccak256::path_fold(leaf, e as usize, &starts[..32], |level, j, children| {
        up::node(&p, level, j as u32, children)
    });
    out.extend_from_slice(&fold);
    out
}

#[test]
fn a_whole_leaf_is_upstream_s_bytes() {
    let theirs = whole::LEAVES.map(upstream_whole);
    for (e, theirs) in whole::LEAVES.into_iter().zip(&theirs) {
        let mut ours = Vec::new();
        whole::ours(e, &mut |part| ours.extend_from_slice(part));
        assert_eq!(ours.len(), 20 + 32 + 20 + 32 + 4 * 1600 + 20 + 20);
        assert!(ours == *theirs, "leaf {e}");
    }
    // The literals the Cortex-M33 run compares with are upstream's.
    assert_eq!(theirs.each_ref().map(|bytes| hex(&keccak256::hash(bytes))), whole::EXPECTED);
    assert!(theirs.iter().zip(whole::EXPECTED).all(|(bytes, expected)| whole::is(&keccak256::hash(bytes), expected)));
    assert!(!whole::is(&keccak256::hash(&theirs[0]), whole::EXPECTED[1]));
}

/// The leaves of testdata's signatures, which upstream `sign` made: our chain ends and leaf from the seed are the
/// leaf those signatures verify to, and each signature's values are our chains at its digits.
#[test]
fn the_leaves_of_testdata_come_from_the_seed() {
    for v in vectors() {
        let mut starts = [[0; 20]; V];
        xmss::wots_secrets(&p(), &SEED, v.e, &mut starts);
        assert_eq!(starts, upstream_starts(&p(), v.e));
        let ends: [Node; V] = core::array::from_fn(|i| xmss::chain(&p(), v.e, i, 0, CHAIN_LEN - 1, starts[i]));
        assert_eq!(xmss::wots_pk(&p(), v.e, &ends), leaf_hash(&v), "leaf {}", v.e);
        let x = up::codeword(&xmss::digest(&digest_input(&v.randomizer, &p(), &root(), v.e, &v.m))).unwrap();
        for i in 0..V {
            assert_eq!(xmss::chain(&p(), v.e, i, 0, usize::from(x[i]), starts[i]), v.values[i]);
        }
        assert_eq!(xmss::tree_fold(&p(), v.e, &leaf_hash(&v), &v.path), root());
    }
}

#[test]
fn each_function_is_upstream_s() {
    for tag in 0..50u32 {
        let (p, seed, value): (Node, [u8; 32], Node) = (bytes(tag), bytes(tag + 1000), bytes(tag + 2000));
        let e = [0, 1, tag * 0x0101_0101, u32::MAX - tag, u32::MAX][tag as usize % 5];
        let leaves = [0..=u32::MAX, 0..=(1 << B) - 1, tag..=tag * 7 + 1][tag as usize % 3].clone();
        let mut ours: (Node, [u8; 32]) = Default::default();
        xmss::key_values(&seed, &leaves, &mut ours.0, &mut ours.1);
        assert_eq!(ours, up::key_values(&seed, &leaves));
        for (i, start) in [(0, 0), (79, 1), (tag as usize % V, 2)] {
            for steps in 0..CHAIN_LEN - start {
                assert_eq!(xmss::chain(&p, e, i, start, steps, value), up::chain(&p, e, i, start, steps, value));
            }
        }
        let ends: [Node; V] = core::array::from_fn(|i| bytes(tag * 100 + i as u32));
        assert_eq!(xmss::wots_pk(&p, e, &ends), up::wots_pk(&p, e, &ends));
        let children = [ends[0], ends[1]];
        for level in [1, 2, 31, 32] {
            assert_eq!(xmss::node(&p, level, e, &children), up::node(&p, level, e, &children));
        }
        let path: [Node; 32] = core::array::from_fn(|k| ends[k]);
        let fold = keccak256::path_fold(value, e as usize, &path, |level, j, children| {
            up::node(&p, level, j as u32, children)
        });
        assert_eq!(xmss::tree_fold(&p, e, &value, &path), fold, "leaf {e}");
        let (sk_prf, m): ([u8; 32], [u8; 40]) = (bytes(tag + 3000), bytes(tag + 4000));
        let r0 = upstream_r0(&sk_prf, &p, e, &m);
        assert_eq!(xmss::first_randomizer(&sk_prf, &p, e, &m), r0);
        assert_eq!(xmss::first_randomizer_streamed(&sk_prf, &p, e, &m), r0);
        let input = digest_input(&r0, &p, &value, e, &m);
        assert_eq!(xmss::digest(&input), up::message_digest(&r0, &p, &value, e, &m));
        assert_eq!(xmss::digest_streamed(&input), keccak256::hash(&input));
    }
}
