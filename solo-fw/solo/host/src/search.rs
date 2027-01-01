//! The counter search (§7.3): the least `c` whose randomizer `R0 + c` makes the digest a codeword. One thread.
use keccak256::OUT_LEN;
use lean_xmss::internals::{self, digest_input};
use solo_api::{Message, Node, PublicKey, Q, N};

/// Trials hashed at once.
const BATCH: usize = 64;

/// `base + c`, both 20 bytes big endian, modulo 2^160: a 32-bit word, then a 128-bit one.
pub fn randomizer_plus(base: &Node, c: u32) -> Node {
    let word = |bytes: &[u8]| bytes.iter().fold(0u128, |v, &b| v << 8 | u128::from(b));
    let (low, carry) = word(&base[4..]).overflowing_add(u128::from(c));
    let high = (word(&base[..4]) as u32).wrapping_add(u32::from(carry));
    let mut out = [0u8; N];
    out[..4].copy_from_slice(&high.to_be_bytes());
    out[4..].copy_from_slice(&low.to_be_bytes());
    out
}

/// The least `c` in `from..Q` whose 80 digits sum to 160; `None` when there is none (about one leaf in 6 x 10^10).
pub fn find(pk: &PublicKey, e: u32, m: &Message, r0: &Node, from: u32) -> Option<u32> {
    // Only the randomizer, the input's first `N` bytes, differs between trials: the rest is written once.
    let (mut inputs, mut digests) = ([digest_input(r0, &pk.p, &pk.root, e, m); BATCH], [[0u8; OUT_LEN]; BATCH]);
    let mut first = from;
    while first < Q {
        let n = (Q - first).min(BATCH as u32) as usize;
        for (c, input) in (first..).zip(&mut inputs[..n]) {
            input[..N].copy_from_slice(&randomizer_plus(r0, c));
        }
        keccak256::hash_many(inputs[..n].as_flattened(), internals::DIGEST_INPUT_LEN, digests[..n].as_flattened_mut());
        if let Some(c) = (first..).zip(&digests[..n]).find_map(|(c, d)| internals::codeword(d).is_some().then_some(c)) {
            return Some(c);
        }
        first += n as u32;
    }
    None
}
