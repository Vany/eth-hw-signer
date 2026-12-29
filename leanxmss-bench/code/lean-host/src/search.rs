//! The host's share of a signature: the message rule of the test data and the counter search over the digest
//! upstream defines. Pure: no port, no clock. Tested against `lean-core/testdata/vectors.txt`.
use keccak256::OUT_LEN;
use lean_core::{C_LIMIT, FIRST_LEAF, Message};
use lean_xmss::internals::{Digest, PublicParam, codeword, digest_input, DIGEST_INPUT_LEN};
use lean_xmss::{LeafIndex, Randomizer};

/// Trials hashed at once, as upstream `wots::GRIND_BATCH`.
pub const BATCH: usize = 64;

/// Message `k` of the test data is signed at leaf `2^20 + k`.
pub fn leaf(k: u32) -> LeafIndex {
    FIRST_LEAF + k
}

/// Message `k` of the test data's rule: `b[i] = 31k + 7i + 3 (mod 256)`, the first 4 bytes `BE32(k)`, then 8 zero bytes.
pub fn message(k: u32) -> Message {
    let mut m = core::array::from_fn::<u8, 40, _>(|i| (31 * k + 7 * i as u32 + 3) as u8);
    m[..4].copy_from_slice(&k.to_be_bytes());
    m[32..].fill(0);
    m
}

/// The randomizer `R0 + c` modulo `2^160`, both big endian. Upstream `wots::randomizer_plus`, not public.
pub fn randomizer_plus(r0: &Randomizer, c: u32) -> Randomizer {
    let mut out = *r0;
    let mut carry = c;
    for word in out.rchunks_exact_mut(4) {
        let (sum, over) = u32::from_be_bytes(word.try_into().unwrap()).overflowing_add(carry);
        word.copy_from_slice(&sum.to_be_bytes());
        carry = over as u32;
    }
    out
}

/// The digest input of every trial of key `e`: upstream `wots::digest_input` under the zero randomizer, whose first
/// 20 bytes each trial overwrites.
pub fn template(pp: &PublicParam, root: &Digest, e: LeafIndex, m: &Message) -> [u8; DIGEST_INPUT_LEN] {
    digest_input(&[0; 20], pp, root, e, m)
}

/// Whether `R0 + c` makes the digest of `template` a codeword (its digits sum to 160).
pub fn is_codeword(template: &[u8; DIGEST_INPUT_LEN], r0: &Randomizer, c: u32) -> bool {
    let mut input = *template;
    input[..20].copy_from_slice(&randomizer_plus(r0, c));
    codeword(&keccak256::hash(&input)).is_some()
}

/// The first counter from `c + 1` on, at most 64 further, whose digits don't sum: a refusal to ask the board for.
pub fn non_codeword(template: &[u8; DIGEST_INPUT_LEN], r0: &Randomizer, c: u32) -> Option<u32> {
    (c + 1..c + 1 + BATCH as u32).find(|&next| next < C_LIMIT && !is_codeword(template, r0, next))
}

/// The least `c` below [`C_LIMIT`] whose randomizer `R0 + c` makes the digest of `template` a codeword, with the
/// Keccak-f calls spent (`keccak256::hash_many`, whole batches of [`BATCH`]). `None`: no counter below the limit, the
/// leaf is burnt. Upstream `wots::least_trial` searches the same way, up to `2^32`.
pub fn least_c(template: &[u8; DIGEST_INPUT_LEN], r0: &Randomizer) -> Option<(u32, usize)> {
    const _: () = assert!(DIGEST_INPUT_LEN < keccak256::RATE && C_LIMIT as usize % BATCH == 0);
    let (mut inputs, mut digests) = ([*template; BATCH], [[0u8; OUT_LEN]; BATCH]);
    let mut first = 0;
    while first < C_LIMIT {
        for (c, input) in (first..first + BATCH as u32).zip(&mut inputs) {
            input[..20].copy_from_slice(&randomizer_plus(r0, c));
        }
        keccak256::hash_many(inputs.as_flattened(), DIGEST_INPUT_LEN, digests.as_flattened_mut());
        if let Some(k) = digests.iter().position(|d| codeword(d).is_some()) {
            return Some((first + k as u32, first as usize + BATCH));
        }
        first += BATCH as u32;
    }
    None
}

/// The first randomizer, `hash_secret` of `SK.prf | P | FRAME | M | BE32(e)`, the first 20 bytes. Upstream
/// `hash::first_randomizer`, not public: the host takes R0 from the board, so only the tests need it.
#[cfg(test)]
pub(crate) fn first_randomizer(
    sk_prf: &[u8; 32],
    pp: &PublicParam,
    e: LeafIndex,
    m: &Message,
) -> Randomizer {
    keccak256::truncate(keccak256::hash_secret(&[sk_prf, pp, &lean_xmss::internals::FRAME, m, &e.to_be_bytes()]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::testdata;

    fn key_values() -> (PublicParam, [u8; 32]) {
        lean_xmss::internals::key_values(&lean_core::SEED, &(0..=(1u32 << lean_core::B) - 1))
    }

    #[test]
    fn messages_follow_the_rule() {
        let vectors = testdata::vectors();
        for (k, vector) in vectors.iter().enumerate() {
            assert_eq!(message(k as u32), vector.message, "message {k}");
            assert_eq!(leaf(k as u32), vector.leaf, "leaf {k}");
            assert_eq!(message(k as u32)[..4], (k as u32).to_be_bytes());
            assert_eq!(message(k as u32)[32..], [0; 8]);
        }
    }

    #[test]
    fn least_counter_finds_the_four_vectors() {
        let (pp, sk_prf) = key_values();
        let (_, root) = (pp, <[u8; 20]>::try_from(&lean_core::PUBLIC_KEY[20..]).unwrap());
        for vector in &testdata::vectors() {
            let r0 = first_randomizer(&sk_prf, &pp, vector.leaf, &vector.message);
            let template = template(&pp, &root, vector.leaf, &vector.message);
            let (c, hashed) = least_c(&template, &r0).expect("a counter below 2^21");
            let expected = <[u8; 20]>::try_from(&vector.signature[4..24]).unwrap();
            assert_eq!(randomizer_plus(&r0, c), expected, "leaf {}", vector.leaf);
            assert_eq!(hashed, (c as usize / BATCH + 1) * BATCH);
            assert!(is_codeword(&template, &r0, c));
            assert!((0..c).all(|smaller| !is_codeword(&template, &r0, smaller)), "not the least");
            let bad = non_codeword(&template, &r0, c).expect("a non-codeword nearby");
            assert!(!is_codeword(&template, &r0, bad));
        }
    }

    #[test]
    fn randomizer_plus_carries_and_wraps() {
        let mut r0 = [0xff; 20];
        r0[19] = 0xfe;
        assert_eq!(randomizer_plus(&r0, 1), [0xff; 20]);
        assert_eq!(randomizer_plus(&r0, 2), [0; 20]);
        let mut million = [0; 20];
        million[17] = 0x10;
        assert_eq!(randomizer_plus(&[0; 20], 1 << 20), million);
        let mut low = [0; 20];
        low[19] = 0x7f;
        assert_eq!(randomizer_plus(&[0; 20], 127), low);
    }
}
