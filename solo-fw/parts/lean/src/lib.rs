//! The leanXMSS steps of one signature, as the board's signer calls them (`solo_api::seams::Lean`). This crate only
//! computes: no state, no policy, no commit, no counter of its own. Every byte equals upstream `lean_xmss`'s at the
//! pinned revision.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::hint::black_box;
use keccak256::{digest_of, keccak_f, wipe, PAD_FIRST, PAD_LAST, RATE, STATE_LANES};
use lean_xmss::internals::{self, FRAME};
use solo_api::seams::Lean;
use solo_api::{Message, Node, PublicKey, H, N, SIG_LEN, V};

/// The board's `Lean`.
pub struct LeanXmss;

/// The most [`one_block`] takes: one rate short of a second block.
const ONE_BLOCK_MAX: usize = RATE - 1;

/// Byte `k` of the block into the state: lane `k / 8`, shifted by `8 * (k % 8)`.
fn xor_byte(state: &mut [u64; STATE_LANES], k: usize, byte: u8) {
    state[k / 8] ^= u64::from(byte) << (8 * (k % 8));
}

/// Keccak-256 of `parts`, at most 135 bytes together, by hand: the second code path of `r0` and `digits_again`,
/// which shares with `hash`, `hash_secret` and `Hasher` only `keccak_f`, `digest_of` and `wipe`. More bytes: zeros.
fn one_block(parts: &[&[u8]]) -> keccak256::Hash {
    if parts.iter().map(|part| part.len()).sum::<usize>() > ONE_BLOCK_MAX {
        return [0; keccak256::OUT_LEN];
    }
    let mut state = [0u64; STATE_LANES];
    let mut at = 0;
    for &byte in parts.iter().flat_map(|part| part.iter()) {
        xor_byte(&mut state, at, byte);
        at += 1;
    }
    xor_byte(&mut state, at, PAD_FIRST);
    xor_byte(&mut state, RATE - 1, PAD_LAST);
    keccak_f(&mut state);
    let digest = digest_of(&state);
    wipe(&mut state);
    digest
}

/// `P | SK.prf` of the key of `seed` over `0..=2^b - 1`, as upstream's `key_values`. `b` = 0 or above 32:
/// zeros, and no shift by it.
fn key_values(seed: &[u8; 32], b: u8) -> (Node, [u8; 32]) {
    match b {
        1..=32 => internals::key_values(seed, &(0..=((1u64 << b) - 1) as u32)),
        _ => ([0; N], [0; 32]),
    }
}

/// The first `N` bytes of a full digest, which the caller wipes whole.
fn head(digest: &keccak256::Hash) -> Node {
    core::array::from_fn(|k| digest[k])
}

/// `R0 + c` mod 2^160, both big endian: upstream's `randomizer_plus` is private. A 32-bit word, then a 128-bit
/// one, as upstream adds them.
fn r0_plus(r0: &Node, c: u32) -> Node {
    let high = u32::from_be_bytes([r0[0], r0[1], r0[2], r0[3]]);
    let low = u128::from_be_bytes(core::array::from_fn(|k| r0[k + 4]));
    let (low, carry) = low.overflowing_add(u128::from(c));
    let high = high.wrapping_add(u32::from(carry));
    let mut r = [0u8; N];
    r[..4].copy_from_slice(&high.to_be_bytes());
    r[4..].copy_from_slice(&low.to_be_bytes());
    r
}

/// The same sum one byte at a time, from byte 19 up to byte 0: the second code path's own. `carry` is what is
/// still to add at a byte and above: `c` to begin with, then only what the bytes below overflowed. It stays within
/// 32 bits: `sum` is at most 510, so the next `carry` at most 2^24.
fn r0_plus_bytewise(r0: &Node, c: u32) -> Node {
    let mut carry = c;
    let mut r = *r0;
    for byte in r.iter_mut().rev() {
        let sum = u32::from(*byte) + (carry & 0xff);
        *byte = sum as u8;
        carry = (carry >> 8) + (sum >> 8);
    }
    r
}

/// The 80 chain starts of leaf `e`: SHAKE256 of `P | ADRSc(WOTS_PRF, e) | S`, read to 1600 bytes. Into the
/// caller's buffer, which the caller wipes: an array returned by value can leave a second copy on the stack.
fn chain_starts(seed: &[u8; 32], p: &Node, e: u32, out: &mut [Node; V]) {
    let a = internals::adrs(internals::ADRS_WOTS_PRF, e, 0, 0);
    keccak256::shake256(&[p, &a, seed], out.as_flattened_mut());
}

/// Whether every digit is a position of a chain: above 3, `chain` would leave the scheme.
fn in_chains(x: &[u8; V]) -> bool {
    x.iter().all(|&d| usize::from(d) < internals::CHAIN_LEN)
}

/// The keystream's tag: `KS(x) = SHAKE256("solo infective v1" | x)`.
const MASK_TAG: &[u8] = b"solo infective v1";

impl Lean for LeanXmss {
    fn climb(&self, p: &Node, e: u32, leaf: &Node, path: &[Node; H]) -> Node {
        keccak256::path_fold(*leaf, e as usize, path, |level, j, children| {
            internals::node(p, level, j as u32, children)
        })
    }

    /// `P` is public: only `SK.prf`, the other half, is wiped.
    fn param(&self, seed: &[u8; 32], b: u8) -> Node {
        let (p, mut prf) = key_values(seed, b);
        wipe(&mut prf);
        p
    }

    fn prf(&self, seed: &[u8; 32], b: u8) -> [u8; 32] {
        key_values(seed, b).1
    }

    /// `Trunc20(Keccak-256(prf | P | FRAME | M | BE32(e)))` once through `hash_secret` and once through `one_block`.
    /// The second path's inputs go through `black_box`, so that the optimizer can't merge the two.
    fn r0(&self, prf: &[u8; 32], p: &Node, m: &Message, e: u32) -> Option<Node> {
        let e = e.to_be_bytes();
        let parts = [prf.as_slice(), p, &FRAME, m, &e];
        let (mut full, mut again) = (keccak256::hash_secret(&parts), one_block(&black_box(parts)));
        let (first, second) = (head(&full), head(&again));
        wipe(&mut full);
        wipe(&mut again);
        (first == second).then_some(first)
    }

    /// `codeword(hash(digest_input(R, P, root, e, M)))` with `R = R0 + c`. Any `c` is computed: the bound is
    /// the caller's.
    fn digits(&self, pk: &PublicKey, e: u32, m: &Message, r0: &Node, c: u32) -> Option<[u8; V]> {
        internals::codeword(&internals::message_digest(&r0_plus(r0, c), &pk.p, &pk.root, e, m))
    }

    /// The second code path: its own sum, `one_block` over the parts behind `black_box`, `internals::digits`
    /// and its own sum check.
    fn digits_again(&self, pk: &PublicKey, e: u32, m: &Message, r0: &Node, c: u32) -> Option<[u8; V]> {
        let r = r0_plus_bytewise(r0, c);
        let e = e.to_be_bytes();
        let parts = [r.as_slice(), &pk.p, &pk.root, &FRAME, m, &e];
        let mut digest = one_block(&black_box(parts));
        let x = internals::digits(&digest);
        wipe(&mut digest);
        let sum = x.iter().fold(0, |sum, &d| sum + usize::from(d));
        (sum == internals::TARGET_SUM).then_some(x)
    }

    /// Every digit is checked before any secret is derived: one above 3 zeroes the values and opens no chain.
    fn open(&self, seed: &[u8; 32], p: &Node, e: u32, digits: &[u8; V], values: &mut [Node; V]) {
        if !in_chains(digits) {
            values.fill([0; N]);
            return;
        }
        // 1600 bytes of arrays on the stack, about 540 more in the hash below: the chain starts.
        let mut starts = [[0; N]; V];
        chain_starts(seed, p, e, &mut starts);
        for i in 0..V {
            values[i] = internals::chain(p, e, i, 0, usize::from(digits[i]), starts[i]);
        }
        wipe(starts.as_flattened_mut());
    }

    /// The one-time public key over the chain ends: a digit above 3 gives a zero node.
    fn leaf(&self, p: &Node, e: u32, digits: &[u8; V], values: &[Node; V]) -> Node {
        if !in_chains(digits) {
            return [0; N];
        }
        // 1600 bytes of arrays on the stack, about 540 more in the hash below: the values, each overwritten by
        // its chain's end. One named buffer: an array returned by value can leave a second copy on the stack.
        let mut ends = *values;
        for (i, (end, &d)) in ends.iter_mut().zip(digits).enumerate() {
            let d = usize::from(d);
            *end = internals::chain(p, e, i, d, internals::CHAIN_LEN - 1 - d, *end);
        }
        internals::wots_pk(p, e, &ends)
    }

    /// The leaf hash of `e` from the seed alone, the import check (§5.2): the starts as in `open`, each
    /// completed with 3 steps in place of the start, the buffer wiped after.
    fn leaf_from_seed(&self, seed: &[u8; 32], p: &Node, e: u32) -> Node {
        // 1600 bytes of arrays on the stack, about 540 more in the hash below: the starts, each overwritten by its end.
        let mut values = [[0; N]; V];
        chain_starts(seed, p, e, &mut values);
        for (i, value) in values.iter_mut().enumerate() {
            *value = internals::chain(p, e, i, 0, internals::CHAIN_LEN - 1, *value);
        }
        let leaf = internals::wots_pk(p, e, &values);
        wipe(values.as_flattened_mut());
        leaf
    }

    /// `KS(computed)`, then `KS(sealed)`, XORed over the signature, both always (§7.4): equal roots leave it as
    /// it is, others make it noise. The roots are never compared; the second goes through `black_box`.
    fn mask(&self, computed: &Node, sealed: &Node, signature: &mut [u8; SIG_LEN]) {
        // 2264 bytes of arrays on the stack, about 540 more in the hash below: one keystream, used twice.
        let mut ks = [0u8; SIG_LEN];
        for root in [computed, &black_box(*sealed)] {
            keccak256::shake256(&[MASK_TAG, root], &mut ks);
            for (byte, k) in signature.iter_mut().zip(&ks) {
                *byte ^= k;
            }
        }
        wipe(&mut ks);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `one_block` is `keccak256::hash` for every length 0..=135, cut into parts in different ways; 136 bytes: zeros.
    #[test]
    fn one_block_is_keccak_256() {
        let data: [u8; 136] = core::array::from_fn(|i| (7 * i + 3) as u8);
        let mut parts = [&data[..0]; 272];
        for n in 0..=135 {
            for cut in [1, 7, 13, 64, 135, 136] {
                let mut len = 0;
                for part in data[..n].chunks(cut) {
                    // An empty part between every two.
                    parts[len..len + 2].copy_from_slice(&[&data[..0], part]);
                    len += 2;
                }
                assert_eq!(one_block(&parts[..len]), keccak256::hash(&data[..n]), "{n} bytes cut at {cut}");
            }
            assert_eq!(one_block(&[]), keccak256::hash(&[]));
        }
        assert_eq!(one_block(&[&data]), [0; keccak256::OUT_LEN]);
        assert_eq!(one_block(&[&data[..100], &data[100..]]), [0; keccak256::OUT_LEN]);
    }
}
