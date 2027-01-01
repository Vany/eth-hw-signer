//! The test doubles. The expected bytes come from upstream `keccak256` over the inputs named below, and one
//! vector is a literal it printed, so nothing here is what the vault under test produced.
use std::cell::Cell;

use solo_api::records::{KeyItem, LeafRange, Network};
use solo_api::seams::{AdminCheck, Secret, Vault};
use solo_api::PublicKey;
use solo_fw_frame_test::test_parts::{TestAdmin, TestVault};

const KEY_TAG: &[u8] = b"solo test vault, no protection";
const TAG_TAG: &[u8] = b"solo test tag";

fn pubkey() -> PublicKey {
    PublicKey { p: core::array::from_fn(|i| 0x10 + i as u8), root: core::array::from_fn(|i| 0xA0 ^ i as u8) }
}

fn plain() -> [u8; 32] {
    core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(5))
}

/// The formula, written out with upstream's SHAKE256 only.
fn expected_key(which: Secret, pubkey: &PublicKey, generation: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    keccak256::shake256(&[KEY_TAG, &[which as u8], &pubkey.p, &pubkey.root, &generation.to_be_bytes()], &mut key);
    key
}

fn expected_sealed(which: Secret, pubkey: &PublicKey, generation: u32, plain: &[u8; 32]) -> [u8; 64] {
    let key = expected_key(which, pubkey, generation);
    let mut tag = [0u8; 32];
    keccak256::shake256(&[TAG_TAG, &key, plain], &mut tag);
    let mut sealed = [0u8; 64];
    sealed[..32].copy_from_slice(&core::array::from_fn::<u8, 32, _>(|i| plain[i] ^ key[i]));
    sealed[32..36].copy_from_slice(&generation.to_be_bytes());
    sealed[36..].copy_from_slice(&tag[..28]);
    sealed
}

fn item(sealed: [u8; 64]) -> KeyItem {
    KeyItem {
        pubkey: pubkey(),
        b: 21,
        range: LeafRange { lo: 1 << 20, hi: 1 << 21 },
        vrf_root: [7; 40],
        network: Network { genesis_validators_root: [0; 32], chain_id: 1, genesis_time: 0 },
        sealed_seed: sealed,
        sealed_prf: sealed,
        sealed_vrf: sealed,
    }
}

/// Opens `item`'s `which` and counts what `f` saw; the plain bytes it was given, or `None` when it wasn't called.
fn open(item: &KeyItem, which: Secret) -> (bool, Option<[u8; 32]>, usize) {
    let (calls, seen) = (Cell::new(0), Cell::new(None));
    let opens = TestVault.open(item, which, &mut |plain| {
        calls.set(calls.get() + 1);
        seen.set(Some(*plain));
    });
    (opens, seen.get(), calls.get())
}

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes().chunks_exact(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
}

#[test]
fn the_admin_check_accepts_exactly_the_empty_authorization() {
    let hash = [3; 32];
    assert!(TestAdmin.verify(&hash, b"anything signed", b""));
    assert!(!TestAdmin.verify(&hash, b"anything signed", b"x"));
    assert!(!TestAdmin.verify(&hash, b"", &[0]));
    assert!(!TestAdmin.verify(&[0; 32], b"", &[0xff; 3309]));
}

#[test]
fn seal_is_the_formula() {
    let (which, generation, plain) = (Secret::Prf, 0x0102_0304, plain());
    let sealed = TestVault.seal(which, &pubkey(), generation, &plain).expect("sealing never fails");
    assert_eq!(sealed, expected_sealed(which, &pubkey(), generation, &plain));
    // Printed by upstream keccak256 alone for which = Prf, P = 10..23, root = A0^i, G = 01020304.
    let literal = "eb64a5f5daa9232276c3830b95859a032226ebffa6f257e546e6fee92ba6b3630102030497b14b539a8293e77a64ceed4517c7fca15b76c26da1a57084aac333";
    assert_eq!(sealed[..], unhex(literal));
    // Every purpose and generation has its own key, so its own bytes.
    let seed = TestVault.seal(Secret::Seed, &pubkey(), generation, &plain).unwrap();
    let later = TestVault.seal(which, &pubkey(), generation + 1, &plain).unwrap();
    assert_ne!(seed[..32], sealed[..32]);
    assert_ne!(later[..32], sealed[..32]);
    assert_eq!(&later[32..36], &0x0102_0305u32.to_be_bytes());
}

#[test]
fn the_vault_opens_what_it_sealed() {
    let plain = plain();
    for (which, field) in [(Secret::Seed, 0usize), (Secret::Prf, 1), (Secret::Vrf, 2)] {
        let sealed = TestVault.seal(which, &pubkey(), 7, &plain).unwrap();
        let mut it = item([0; 64]);
        match field {
            0 => it.sealed_seed = sealed,
            1 => it.sealed_prf = sealed,
            _ => it.sealed_vrf = sealed,
        }
        let (opens, seen, calls) = open(&it, which);
        assert!(opens && calls == 1, "{which:?}");
        assert_eq!(seen, Some(plain), "{which:?}");
        // The same bytes under another purpose: its key is another one, so the tag doesn't match.
        for other in [Secret::Seed, Secret::Prf, Secret::Vrf].into_iter().filter(|other| *other as u8 != which as u8) {
            assert_eq!(open(&item(sealed), other), (false, None, 0), "{other:?} of a sealed {which:?}");
        }
    }
}

#[test]
fn a_changed_bit_in_the_sealed_bytes_never_opens() {
    let which = Secret::Seed;
    let sealed = TestVault.seal(which, &pubkey(), 9, &plain()).unwrap();
    assert_eq!(open(&item(sealed), which).0, true);
    for at in 0..64 {
        for bit in [0u8, 1, 7] {
            let mut changed = sealed;
            changed[at] ^= 1 << bit;
            assert_eq!(open(&item(changed), which), (false, None, 0), "byte {at} bit {bit}");
        }
    }
}

#[test]
fn another_key_or_generation_never_opens() {
    let which = Secret::Vrf;
    let sealed = TestVault.seal(which, &pubkey(), 2, &plain()).unwrap();
    let mut other_p = item(sealed);
    other_p.pubkey.p[19] ^= 1;
    let mut other_root = item(sealed);
    other_root.pubkey.root[0] ^= 0x80;
    let other_generation = item(TestVault.seal(which, &pubkey(), 3, &plain()).unwrap());
    assert_eq!(open(&other_p, which), (false, None, 0));
    assert_eq!(open(&other_root, which), (false, None, 0));
    // Another generation is another sealed value: it opens its own plain, nothing of the first.
    assert_eq!(open(&other_generation, which).1, Some(plain()));
    assert_ne!(other_generation.sealed_vrf, sealed);
}
