//! This crate against upstream `keccak256` (leanVM 10faa2fc) and against the literals
//! of `kat`. On the host this is the portable path; `qemu/` runs the assembly against the same literals and
//! against the portable path.
use keccak_m33::{hash, hash_secret, kat, keccak_f, shake256, th, wipe, Hasher, State};

/// xorshift64*: test input, nothing more.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn keccak_f_matches_upstream_on_many_states() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    // Every single-bit state, then random ones, then a long walk.
    let single = (0..1600).map(|bit| core::array::from_fn(|i| u64::from(i == bit / 64) << (bit % 64)));
    let random: Vec<[u64; 25]> = (0..2000).map(|_| core::array::from_fn(|_| rng.next())).collect();
    for state in single.chain(random).chain([[0; 25], [u64::MAX; 25]]) {
        let (mut ours, mut theirs) = (state, state);
        keccak_f(&mut ours);
        keccak256::keccak_f(&mut theirs);
        assert_eq!(ours, theirs, "from {state:x?}");
    }
    let (mut ours, mut theirs) = ([7; 25], [7; 25]);
    for _ in 0..1000 {
        keccak_f(&mut ours);
        keccak256::keccak_f(&mut theirs);
    }
    assert_eq!(ours, theirs);
}

#[test]
fn state_permute_is_keccak_f() {
    // On the host a lane's two words are its halves.
    let mut rng = Rng(3);
    let mut lanes: [u64; 25] = core::array::from_fn(|_| rng.next());
    let mut state = State::new();
    for (i, lane) in lanes.iter().enumerate() {
        (state.words_mut()[2 * i], state.words_mut()[2 * i + 1]) = (*lane as u32, (*lane >> 32) as u32);
    }
    state.permute();
    keccak256::keccak_f(&mut lanes);
    let got: [u64; 25] =
        core::array::from_fn(|i| u64::from(state.words_mut()[2 * i]) | u64::from(state.words_mut()[2 * i + 1]) << 32);
    assert_eq!(got, lanes);
}

#[test]
fn hash_matches_upstream_at_every_length_to_300() {
    let mut rng = Rng(1);
    for n in (0..=300).chain([407, 408, 409, 1642, 4096]) {
        let data = rng.bytes(n);
        let want = keccak256::hash(&data);
        assert_eq!(hash(&data), want, "{n} bytes");
        let (a, b) = data.split_at(n / 3);
        assert_eq!(hash_secret(&[a, &[], b]), want, "{n} bytes in parts");
        for split in [1, 7, 8, 37, 135, 136, 137] {
            let mut hasher = Hasher::new();
            data.chunks(split).for_each(|chunk| {
                hasher.update(chunk);
            });
            assert_eq!(hasher.finalize(), want, "{n} bytes in {split}-byte updates");
            // Finalizing does not end the stream.
            let more = rng.bytes(split);
            hasher.update(&more);
            assert_eq!(hasher.clone().finalize(), keccak256::hash(&[&data[..], &more].concat()), "{n} + {split}");
        }
    }
}

#[test]
fn shake256_matches_upstream_to_1600_bytes() {
    let mut rng = Rng(2);
    for out_len in 0..=1600 {
        // Input lengths around the block boundary too.
        let len = [out_len % 140, 135, 136, 137, 74, 0][out_len % 6];
        let data = rng.bytes(len);
        let (mut ours, mut theirs) = (vec![0xEE; out_len], vec![0x11; out_len]);
        let (a, b) = data.split_at(len / 2);
        shake256(&[a, b], &mut ours);
        keccak256::shake256(&[&data], &mut theirs);
        assert_eq!(ours, theirs, "{len} bytes in, {out_len} out");
    }
    for len in 0..=300 {
        let data = rng.bytes(len);
        let (mut ours, mut theirs) = ([0; 52], [0; 52]);
        shake256(&[&data], &mut ours);
        keccak256::shake256(&[&data], &mut theirs);
        assert_eq!(ours, theirs, "{len} bytes in");
    }
}

#[test]
fn th_matches_upstream() {
    let mut rng = Rng(4);
    for len in [0, 20, 40, 93, 94, 95, 1600] {
        let (p, a, x) = (rng.bytes(20), rng.bytes(22), rng.bytes(len));
        let (p, a): ([u8; 20], [u8; 22]) = (p.try_into().unwrap(), a.try_into().unwrap());
        assert_eq!(th(&p, &a, &x), keccak256::th(&p, &a, &x), "{len} bytes");
        let wide: [u8; 32] = core::array::from_fn(|k| k as u8);
        assert_eq!(th(&wide, &a, &x), keccak256::th(&wide, &a, &x), "{len} bytes, N = 32");
    }
}

#[test]
fn the_literals_are_upstream_s_and_this_build_s() {
    let mut zero = [0; 25];
    keccak256::keccak_f(&mut zero);
    assert_eq!(zero, kat::F_ZERO);
    assert_eq!(keccak256::hash(b""), kat::EMPTY);
    assert_eq!(keccak256::hash(b"abc"), kat::ABC);
    assert_eq!(keccak256::hash(&core::array::from_fn::<u8, 135, _>(|k| k as u8)), kat::COUNT);
    let mut out = [0; 32];
    keccak256::shake256(&[], &mut out);
    assert_eq!(out, kat::SHAKE_EMPTY);
    keccak256::shake256(&[&[0xA3; 200]], &mut out);
    assert_eq!(out, kat::SHAKE_A3);
    assert_eq!(kat::check(), Ok(()));
}

/// The control: one wrong bit in an expected value fails the comparison the tests above make.
#[test]
#[should_panic(expected = "from")]
fn control_one_wrong_expected_bit_fails() {
    let mut ours = [0; 25];
    keccak_f(&mut ours);
    let mut wrong = kat::F_ZERO;
    wrong[24] ^= 1 << 63;
    assert_eq!(ours, wrong, "from zero");
}

#[test]
fn wipe_zeroes() {
    let mut bytes = [0xA5u8; 300];
    wipe(&mut bytes);
    assert!(bytes.iter().all(|&b| b == 0));
    let mut lanes = [[u64::MAX; 25]; 3];
    wipe(&mut lanes);
    assert!(lanes.as_flattened().iter().all(|&l| l == 0));
}
