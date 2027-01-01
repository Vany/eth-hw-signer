//! Upstream is the judge: every expected value comes from `lean_xmss` or from the test data, none from the code under
//! test. Random inputs are SHAKE256 of a counter, so the tests are the same every time.
use keccak256::{hash_secret, shake256};
use lean_xmss::internals::{
    codeword, digits, key_values, message_digest, sig_chain_values, sig_path, sig_randomizer, wots_leaf, FRAME,
};
use lean_xmss::{sign, verify, LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature};
use solo_api::seams::Lean;
use solo_api::{Message, Node, PublicKey, H, N, SIG_LEN, V};
use solo_lean::LeanXmss;

const LEAN: LeanXmss = LeanXmss;

/// `LEN` bytes of SHAKE256 of a counter.
fn shake<const LEN: usize>(counter: u32) -> [u8; LEN] {
    let mut out = [0u8; LEN];
    shake256(&[&counter.to_be_bytes()], &mut out);
    out
}

/// Bytes in hex.
fn unhex(hex: &str) -> Vec<u8> {
    assert!(hex.len() % 2 == 0);
    (0..hex.len()).step_by(2).map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap()).collect()
}

/// A key's public key as the board holds it.
fn public_key(pk: &LeanXmssPublicKey) -> PublicKey {
    let bytes = pk.to_bytes();
    PublicKey {
        p: bytes[..N].try_into().unwrap(),
        root: bytes[N..].try_into().unwrap(),
    }
}

/// The least `c` whose digits sum to 160, as the signer searches it; the test fails after 2^22 tries.
fn least_c(key: &PublicKey, e: u32, m: &Message, r0: &Node) -> u32 {
    (0..1 << 22).find(|&c| LEAN.digits(key, e, m, r0, c).is_some()).expect("a codeword within 2^22 tries")
}

/// `R0 + c` mod 2^160 as 20 big-endian bytes: the test's own, as upstream's `randomizer_plus` is private.
fn plus(r0: &Node, c: u32) -> Node {
    let high = u32::from_be_bytes(r0[..4].try_into().unwrap());
    let (low, carry) = u128::from_be_bytes(r0[4..].try_into().unwrap()).overflowing_add(u128::from(c));
    let mut r = [0u8; N];
    r[..4].copy_from_slice(&high.wrapping_add(carry as u32).to_be_bytes());
    r[4..].copy_from_slice(&low.to_be_bytes());
    r
}

/// Of an upstream signature: `r0`, then the least `c` whose digits are a codeword. Both code paths give them, they
/// are upstream's codeword under the signature's own randomizer, and `R0 + c` is that randomizer.
fn r0_and_digits(key: &PublicKey, prf: &[u8; 32], m: &Message, sig: &LeanXmssSignature) -> (Node, u32, [u8; V]) {
    let e = sig.leaf_index();
    let r0 = LEAN.r0(prf, &key.p, m, e).unwrap();
    let c = least_c(key, e, m, &r0);
    let x = LEAN.digits(key, e, m, &r0, c).unwrap();
    assert_eq!(LEAN.digits_again(key, e, m, &r0, c), Some(x));
    let upstream = codeword(&message_digest(sig_randomizer(sig), &key.p, &key.root, e, m)).unwrap();
    assert_eq!(x, upstream);
    assert_eq!(plus(&r0, c), *sig_randomizer(sig));
    (r0, c, x)
}

/// `r0` is upstream's first randomizer, `Trunc20(Keccak-256(SK.prf | P | FRAME | M | BE32(e)))`: both paths agree.
#[test]
fn r0_is_the_first_randomizer() {
    let seed: [u8; 32] = shake(0);
    let (p, prf) = key_values(&seed, &(0..=1023));
    for k in 0..8u32 {
        let m: Message = shake(k);
        let want: Node = hash_secret(&[&prf, &p, &FRAME, &m, &k.to_be_bytes()])[..N].try_into().unwrap();
        assert_eq!(LEAN.r0(&prf, &p, &m, k), Some(want));
    }
}

/// `param` and `prf` are upstream's `key_values` for every `b` from 1 to 32; at `b` = 0 and above 32 both are zeros.
#[test]
fn param_and_prf_are_key_values() {
    let seed: [u8; 32] = shake(7);
    assert_eq!((LEAN.param(&seed, 32), LEAN.prf(&seed, 32)), key_values(&seed, &(0..=u32::MAX)));
    for b in 1..32u8 {
        let last = ((1u64 << b) - 1) as u32;
        assert_eq!((LEAN.param(&seed, b), LEAN.prf(&seed, b)), key_values(&seed, &(0..=last)));
    }
    for b in [0, 33, 255] {
        assert_eq!((LEAN.param(&seed, b), LEAN.prf(&seed, b)), ([0; N], [0; 32]));
    }
}

/// `climb` reaches the upstream root from upstream's leaf (`wots_leaf`) over the upstream path, on real signatures.
#[test]
fn climb_reaches_the_root() {
    let seed: [u8; 32] = shake(0);
    let sk = LeanXmssExpandedSecretKey::pruned(&seed, 10).unwrap();
    let pk = sk.public_key();
    let key = public_key(&pk);
    assert_eq!(LEAN.param(&seed, 10), key.p);
    for e in [0, 1, 512, 1023] {
        let m: Message = shake(e + 1);
        let sig = sign(&sk, &m, e);
        assert!(verify(&pk, &m, &sig));
        let leaf = wots_leaf(&key.p, &key.root, e, &m, sig_randomizer(&sig), sig_chain_values(&sig)).unwrap();
        assert_eq!(LEAN.climb(&key.p, e, &leaf, sig_path(&sig)), key.root);
    }
}

/// Whole signatures of a key pruned at `b` = 10, at leaves 0, 1, 512 and 1023, 5 messages each: `param`, `prf`, `r0`,
/// the least `c`, its digits and the opened chains give `BE32(e) | R | values | path`, byte for byte the upstream
/// signature; `leaf` of the values climbs to the upstream root, and `leaf_from_seed` gives that leaf.
#[test]
fn whole_signatures_match_upstream() {
    let seed: [u8; 32] = shake(0);
    let sk = LeanXmssExpandedSecretKey::pruned(&seed, 10).unwrap();
    let pk = sk.public_key();
    let key = public_key(&pk);
    assert_eq!(LEAN.param(&seed, 10), key.p);
    let prf = LEAN.prf(&seed, 10);
    for e in [0, 1, 512, 1023] {
        for k in 0..5u32 {
            let m: Message = shake(1000 * e + k + 1);
            let sig = sign(&sk, &m, e);
            assert!(verify(&pk, &m, &sig));
            let (r0, c, x) = r0_and_digits(&key, &prf, &m, &sig);
            let mut values = [[0xaa; N]; V];
            LEAN.open(&seed, &key.p, e, &x, &mut values);
            assert_eq!(signature_bytes(e, &plus(&r0, c), &values, sig_path(&sig)), sig.to_bytes());
            let leaf = LEAN.leaf(&key.p, e, &x, &values);
            assert_eq!(LEAN.climb(&key.p, e, &leaf, sig_path(&sig)), key.root, "leaf {e}, message {k}");
            assert_eq!(LEAN.leaf_from_seed(&seed, &key.p, e), leaf, "leaf {e}");
        }
    }
}

/// `BE32(e) | R | values | path`.
fn signature_bytes(e: u32, r: &Node, values: &[Node; V], path: &[Node; H]) -> Vec<u8> {
    let mut bytes = e.to_be_bytes().to_vec();
    bytes.extend_from_slice(r);
    bytes.extend_from_slice(values.as_flattened());
    bytes.extend_from_slice(path.as_flattened());
    bytes
}

/// The sum `R0 + c` at its edges. A random input is a codeword about once in 84 000 times, so for each pair a message
/// is sought (at most 2^22 tries) under which upstream's codeword of the expected `R` exists: both functions return
/// exactly it.
#[test]
fn the_sum_is_right_at_its_edges() {
    let (p, _) = key_values(&shake(11), &(0..=1023));
    let key = PublicKey { p, root: shake(12) };
    let ff = [0xff; N];
    let q_minus_1 = (1 << 21) - 1;
    // A node whose last `bytes` bytes are 0xFF.
    fn low_ones(bytes: usize) -> Node {
        core::array::from_fn(|k| u8::from(k >= N - bytes) * 0xff)
    }
    let pairs = [
        (ff, 0, "ffffffffffffffffffffffffffffffffffffffff"),
        (ff, 1, "0000000000000000000000000000000000000000"),
        (ff, q_minus_1, "00000000000000000000000000000000001ffffe"),
        (ff, u32::MAX, "00000000000000000000000000000000fffffffe"),
        (low_ones(4), 1, "0000000000000000000000000000000100000000"),
        (low_ones(4), q_minus_1, "00000000000000000000000000000001001ffffe"),
        (low_ones(8), 1, "0000000000000000000000010000000000000000"),
        (low_ones(8), q_minus_1, "00000000000000000000000100000000001ffffe"),
        (low_ones(16), 1, "0000000100000000000000000000000000000000"),
        (low_ones(16), q_minus_1, "00000001000000000000000000000000001ffffe"),
    ];
    let e = 77;
    for (r0, c, want) in pairs {
        let want: Node = unhex(want).try_into().unwrap();
        let found = (0..1u32 << 22).find_map(|trial| {
            let m: Message = shake(trial);
            codeword(&message_digest(&want, &key.p, &key.root, e, &m)).map(|x| (m, x))
        });
        let (m, x) = found.unwrap_or_else(|| panic!("no codeword under {want:02x?} within 2^22 tries"));
        assert_eq!(LEAN.digits(&key, e, &m, &r0, c), Some(x), "c = {c}");
        assert_eq!(LEAN.digits_again(&key, e, &m, &r0, c), Some(x), "c = {c}");
    }
}

/// A sum one below and one above 160 is no codeword: a message with such digits is sought under upstream's `digits`.
#[test]
fn a_sum_next_to_160_is_refused() {
    let (p, _) = key_values(&shake(41), &(0..=1023));
    let key = PublicKey { p, root: shake(42) };
    let (r0, c, e) = (shake(43), 5, 78);
    let r = plus(&r0, c);
    for want in [159, 161] {
        let m: Message = (0..1u32 << 22)
            .map(shake)
            .find(|m| digits(&message_digest(&r, &key.p, &key.root, e, m)).iter().map(|&d| u32::from(d)).sum::<u32>() == want)
            .expect("a message within 2^22 tries");
        assert_eq!(LEAN.digits(&key, e, &m, &r0, c), None, "sum {want}");
        assert_eq!(LEAN.digits_again(&key, e, &m, &r0, c), None, "sum {want}");
    }
}

/// 10 000 random inputs: both functions give upstream's answer (`Some` isn't expected there).
#[test]
fn digits_agree_with_upstream_on_random_inputs() {
    let (p, _) = key_values(&shake(21), &(0..=u32::MAX));
    let key = PublicKey { p, root: shake(22) };
    for trial in 0..10_000u32 {
        let c = u32::from_be_bytes(shake::<4>(trial + 10_000));
        let e = u32::from_be_bytes(shake::<4>(trial + 30_000));
        let (r0, m): (Node, Message) = (shake(trial), shake(trial + 20_000));
        let want = codeword(&message_digest(&plus(&r0, c), &key.p, &key.root, e, &m));
        assert_eq!(LEAN.digits(&key, e, &m, &r0, c), want, "trial {trial}");
        assert_eq!(LEAN.digits_again(&key, e, &m, &r0, c), want, "trial {trial}");
    }
}

/// The public test key (`testdata`, `b` = 23, a public test seed): `param` is its `P`, and each of the
/// four lines of `vectors.txt` (`SIG e M signature`) comes out byte for byte from the seed, the key's `root` and the
/// 32 path nodes of the line's own signature. The `b` = 23 tree is never built.
#[test]
fn the_test_vectors_come_out_byte_for_byte() {
    let key_txt = include_str!("../testdata/key.txt");
    let field = |name: &str| key_txt.lines().find_map(|line| line.strip_prefix(name)).unwrap().trim();
    let b: u8 = field("b ").parse().unwrap();
    let seed: [u8; 32] = unhex(field("seed ")).try_into().unwrap();
    let pk = unhex(field("pk "));
    assert_eq!((b, pk.len()), (23, 2 * N));
    let (p, root) = pk.split_at(N);
    let key = PublicKey { p: p.try_into().unwrap(), root: root.try_into().unwrap() };
    assert_eq!(LEAN.param(&seed, b), key.p);
    let prf = LEAN.prf(&seed, b);
    let vectors = include_str!("../testdata/vectors.txt");
    assert_eq!(vectors.lines().count(), 4);
    for line in vectors.lines() {
        let mut fields = line.split_whitespace();
        assert_eq!(fields.next(), Some("SIG"));
        let e: u32 = fields.next().unwrap().parse().unwrap();
        let m: Message = unhex(fields.next().unwrap()).try_into().unwrap();
        let want: [u8; SIG_LEN] = unhex(fields.next().unwrap()).try_into().unwrap();
        assert_eq!(fields.next(), None);
        let sig = LeanXmssSignature::from_bytes(&want);
        assert_eq!(sig.leaf_index(), e);
        let (r0, c, x) = r0_and_digits(&key, &prf, &m, &sig);
        let mut values = [[0xaa; N]; V];
        LEAN.open(&seed, &key.p, e, &x, &mut values);
        assert_eq!(signature_bytes(e, &plus(&r0, c), &values, sig_path(&sig)), want, "leaf {e}");
        let leaf = LEAN.leaf(&key.p, e, &x, &values);
        assert_eq!(LEAN.climb(&key.p, e, &leaf, sig_path(&sig)), key.root, "leaf {e}");
        assert_eq!(LEAN.leaf_from_seed(&seed, &key.p, e), leaf, "leaf {e}");
    }
}

/// A digit of 4 or of 255 in any one place: `open` gives 80 zero values and `leaf` a zero node; `values` is 0xAA
/// before each call.
#[test]
fn a_digit_above_three_gives_zeros() {
    let seed: [u8; 32] = shake(3);
    let (p, _) = key_values(&seed, &(0..=1023));
    for bad in [4, 255] {
        for at in 0..V {
            let mut x = [0u8; V];
            x[at] = bad;
            let mut values = [[0xaa; N]; V];
            assert_eq!(LEAN.leaf(&p, 5, &x, &values), [0; N], "digit {bad} at {at}");
            LEAN.open(&seed, &p, 5, &x, &mut values);
            assert_eq!(values, [[0; N]; V], "digit {bad} at {at}");
        }
    }
}

/// `KS(x)`, as the test makes it itself from `shake256`.
fn ks(root: &Node) -> [u8; SIG_LEN] {
    let mut ks = [0u8; SIG_LEN];
    shake256(&[b"solo infective v1", root], &mut ks);
    ks
}

/// `mask` with equal roots leaves the signature as it is. One changed bit in either root changes it to exactly the
/// bytes the test makes itself, and the same mask again restores it.
#[test]
fn mask_is_infective() {
    let computed: Node = shake(31);
    let original: [u8; SIG_LEN] = shake(33);
    let mut signature = original;
    LEAN.mask(&computed, &computed, &mut signature);
    assert_eq!(signature, original);

    let flipped = |node: &Node| {
        let mut node = *node;
        node[7] ^= 1;
        node
    };
    for (a, b) in [(flipped(&computed), computed), (computed, flipped(&computed))] {
        let mut want = original;
        for k in [ks(&a), ks(&b)] {
            for (byte, k) in want.iter_mut().zip(&k) {
                *byte ^= k;
            }
        }
        let mut signature = original;
        LEAN.mask(&a, &b, &mut signature);
        assert_eq!(signature, want);
        assert_ne!(signature, original);
        LEAN.mask(&a, &b, &mut signature);
        assert_eq!(signature, original);
    }
}
