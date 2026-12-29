//! The signer's hash, in one place: every hash the board computes in `begin` and `finish` is a function of this
//! module, and each of them is over `keccak_m33`. Each names the upstream function (leanVM 10faa2fc, `lean_xmss`
//! and `keccak256`) it computes; `tests/xmss.rs` compares them. What upstream gives without hashing (addresses,
//! the digest's input, digits) is still upstream's.
use core::ops::RangeInclusive;

use keccak_m33::{hash, hash_prefix, shake256, th, Hasher};
use lean_xmss::internals::{
    adrs, ADRS_CHAIN, ADRS_KEYS, ADRS_TREE, ADRS_WOTS_PK, ADRS_WOTS_PRF, DIGEST_INPUT_LEN, FRAME, V,
};

use crate::{Message, Node};

/// The hash code in use, as INFO prints it, and its wipe.
pub use keccak_m33::{wipe, IMPL as HASH_IMPL};

/// As upstream `hash::key_values`: `P` and `SK.prf` of the key of `seed` over `leaves`, SHAKE256 of
/// `"leanXMSS" | 0^4 | BE32(first) | BE32(last) | ADRSc(KEYS) | S` read to 52 bytes.
/// Into the caller's places, not by value: a returned tuple would leave a copy of `SK.prf` that nobody can wipe.
pub fn key_values(seed: &[u8; 32], leaves: &RangeInclusive<u32>, p: &mut Node, sk_prf: &mut [u8; 32]) {
    let mut prefix = [0; 20];
    prefix[..8].copy_from_slice(b"leanXMSS");
    prefix[12..16].copy_from_slice(&leaves.start().to_be_bytes());
    prefix[16..].copy_from_slice(&leaves.end().to_be_bytes());
    let mut out = [0; 52];
    shake256(&[&prefix, &adrs(ADRS_KEYS, 0, 0, 0), seed], &mut out);
    p.copy_from_slice(&out[..20]);
    sk_prf.copy_from_slice(&out[20..]);
    wipe(&mut out);
}

/// `PRF_msg`, as upstream `hash::first_randomizer`: the first 20 bytes of `Keccak-256(SK.prf | P | FRAME | M | BE32(e))`.
pub fn first_randomizer(sk_prf: &[u8; 32], p: &Node, e: u32, m: &Message) -> Node {
    hash_prefix(&[sk_prf, p, &FRAME, m, &e.to_be_bytes()])
}

/// The same randomizer through `Hasher` updates: a begin's second code path.
pub fn first_randomizer_streamed(sk_prf: &[u8; 32], p: &Node, e: u32, m: &Message) -> Node {
    let mut hasher = Hasher::new();
    hasher
        .update(sk_prf)
        .update(p)
        .update(&FRAME)
        .update(m)
        .update(&e.to_be_bytes());
    let mut digest = [0; 32];
    hasher.finalize_into(&mut digest);
    let r0 = core::array::from_fn(|k| digest[k]);
    wipe(&mut digest);
    r0
}

/// As upstream `wots::message_digest` of the input `wots::digest_input` lays out: its Keccak-256, all 32 bytes.
pub fn digest(input: &[u8; DIGEST_INPUT_LEN]) -> [u8; 32] {
    hash(input)
}

/// The same digest through a `Hasher`: a finish's second code path.
pub fn digest_streamed(input: &[u8; DIGEST_INPUT_LEN]) -> [u8; 32] {
    Hasher::new().update(input).finalize()
}

/// As upstream `wots::wots_secrets`: the starts of the `v` chains of key `e`, one SHAKE256 of
/// `P | ADRSc(WOTS_PRF, e) | S`, read to `v n` bytes. The caller wipes `out`.
pub fn wots_secrets(p: &Node, seed: &[u8; 32], e: u32, out: &mut [Node; V]) {
    shake256(&[p, &adrs(ADRS_WOTS_PRF, e, 0, 0), seed], out.as_flattened_mut());
}

/// As upstream `wots::chain`: `steps` steps of chain `i` of key `e` from position `start`, each
/// `Th(P, ADRSc(CHAIN, e, i, j), value)`. A value below the one returned is a secret of the key: a loop that
/// overwrites the one value it holds, where a fold kept a copy of the value before the last
/// (`keccak-m33/qemu` looks at the stack after it).
pub fn chain(p: &Node, e: u32, i: usize, start: usize, steps: usize, mut value: Node) -> Node {
    for j in start..start + steps {
        let next = th(p, &adrs(ADRS_CHAIN, e, i as u32, j as u32), &value);
        value = next;
    }
    value
}

/// As upstream `wots::wots_pk`: the Merkle leaf of key `e`, `Th` over its `v` chain ends.
pub fn wots_pk(p: &Node, e: u32, ends: &[Node; V]) -> Node {
    th(p, &adrs(ADRS_WOTS_PK, e, 0, 0), ends.as_flattened())
}

/// As upstream `tree::node`: `Th(P, ADRSc(TREE, 0, level, j), left | right)`.
pub fn node(p: &Node, level: usize, j: u32, children: &[Node; 2]) -> Node {
    th(p, &adrs(ADRS_TREE, 0, level as u32, j), children.as_flattened())
}

/// As upstream `tree::tree_fold` (over `keccak256::path_fold`): the root that `leaf`, at leaf `e`, and its `path`
/// reach. Bit `z` of `e` says whether the node of level `z` is the right child.
pub fn tree_fold(p: &Node, e: u32, leaf: &Node, path: &[Node; 32]) -> Node {
    path.iter().enumerate().fold(*leaf, |current, (z, &sibling)| {
        let children = if (e >> z) & 1 == 0 { [current, sibling] } else { [sibling, current] };
        // In 64 bits: `z + 1` reaches the width of `e`.
        node(p, z + 1, (u64::from(e) >> (z + 1)) as u32, &children)
    })
}
