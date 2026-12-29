//! One leaf's whole signing computation as the board makes it (`lean_core::xmss`, over `keccak_m33`), and
//! upstream's Keccak-256 of the same bytes as literals. Shared: `tests/xmss.rs` makes the bytes with upstream
//! `lean_xmss` too and checks both against the literals on the host; `keccak-m33/qemu` runs [`ours`] with the
//! assembly on a Cortex-M33. No `std` here.
use lean_core::xmss::*;
use lean_core::{Message, Node, B, PUBLIC_KEY, SEED};
use lean_xmss::internals::{digest_input, CHAIN_LEN, V};

/// The first leaf, the first two the firmware signs with (testdata's), and the key's last.
pub const LEAVES: [u32; 4] = [0, 1 << 20, (1 << 20) + 1, (1 << B) - 1];

/// Upstream `keccak256::hash` of each leaf's bytes as upstream `lean_xmss` computes them (`tests/xmss.rs`).
pub const EXPECTED: [&str; 4] = [
    "3272f08f20144aae183d55c7c539ca9e0bd5bdd1110e47727e1bc4c3f44fb19b",
    "9282a8623ea5e01c24e19d09dd1ce719fda26fad3bf1a7f4461343a6aefee7d8",
    "f711490d7aba718ca58e7f48808e5aaa94e6e62244991484a0210d0f2163c768",
    "a2cacc11ccaea18a64172e1f5b0a496a5eb335b3d4e6590ba7b3dea1226929ba",
];

/// Whether `digest` is what `expected` spells in hex.
pub fn is(digest: &[u8; 32], expected: &str) -> bool {
    let spelled = digest.iter().flat_map(|byte| [byte >> 4, byte & 15]).map(|d| b"0123456789abcdef"[d as usize]);
    expected.len() == 64 && spelled.eq(expected.bytes())
}

pub fn message(e: u32) -> Message {
    core::array::from_fn(|k| (31 * e as usize + 7 * k + 3) as u8)
}

/// Leaf `e`'s computation, each result handed to `put` in order: `P`, `SK.prf`, R0, the digest of R0's input, the
/// 80 chain starts, the chain values at positions 1, 2 and 3 (the ends), the leaf, and the root that the leaf
/// reaches over a path made of the first 32 starts. Both code paths of R0 and of the digest must agree, and every
/// chain must reach its end from every digit's position, in the two calls `finish` makes.
pub fn ours(e: u32, put: &mut dyn FnMut(&[u8])) {
    let (p, root): (Node, Node) = (PUBLIC_KEY[..20].try_into().unwrap(), PUBLIC_KEY[20..].try_into().unwrap());
    let (mut p_seed, mut sk_prf) = ([0; 20], [0; 32]);
    key_values(&SEED, &(0..=(1 << B) - 1), &mut p_seed, &mut sk_prf);
    put(&p_seed);
    put(&sk_prf);
    let m = message(e);
    let r0 = first_randomizer(&sk_prf, &p, e, &m);
    assert!(r0 == first_randomizer_streamed(&sk_prf, &p, e, &m), "R0's two paths");
    put(&r0);
    let input = digest_input(&r0, &p, &root, e, &m);
    assert!(digest(&input) == digest_streamed(&input), "the digest's two paths");
    put(&digest(&input));
    let mut starts = [[0; 20]; V];
    wots_secrets(&p, &SEED, e, &mut starts);
    put(starts.as_flattened());
    let mut at = starts;
    for position in 1..CHAIN_LEN {
        for (i, value) in at.iter_mut().enumerate() {
            *value = chain(&p, e, i, position - 1, 1, *value);
        }
        put(at.as_flattened());
    }
    for (i, end) in at.iter().enumerate() {
        for digit in 0..CHAIN_LEN {
            let opened = chain(&p, e, i, 0, digit, starts[i]);
            assert!(chain(&p, e, i, digit, CHAIN_LEN - 1 - digit, opened) == *end, "chain from a digit");
        }
    }
    let leaf = wots_pk(&p, e, &at);
    put(&leaf);
    let path: [Node; 32] = core::array::from_fn(|k| starts[k]);
    put(&tree_fold(&p, e, &leaf, &path));
}
