//! `find` against upstream: the counter it returns is the one `sign` ground, R0 computed here by the formula.
mod common;

use common::scratch;
use lean_xmss::internals::{self, key_values};
use lean_xmss::LeanXmssExpandedSecretKey;
use solo_host::search::{find, randomizer_plus};
use solo_host::testkey::{self, Tree};
use solo_api::{Message, Node};

fn int(bytes: &[u8]) -> u128 {
    bytes.iter().fold(0u128, |v, &b| v << 8 | u128::from(b))
}

/// R0 by the formula: `Trunc20(Keccak-256(SK.prf | P | FRAME | M | BE32(e)))`, not through upstream's private code.
fn r0_of(prf: &[u8; 32], pp: &[u8; 20], e: u32, m: &Message) -> Node {
    let mut r0 = [0u8; 20];
    r0.copy_from_slice(&keccak256::hash(&[&prf[..], &pp[..], &internals::FRAME, m, &e.to_be_bytes()].concat())[..20]);
    r0
}

fn key(tag: &str) -> (std::path::PathBuf, Tree, [u8; 32], [u8; 32], [u8; 20]) {
    let dir = scratch(tag);
    testkey::keygen(&dir, tag, 10, 0..=1023).unwrap();
    let tree = Tree::open(&dir).unwrap();
    let seed = testkey::seed(tag, 10);
    let (pp, prf) = key_values(&seed, &(0..=1023));
    (dir, tree, seed, prf, pp)
}

/// For 50 messages: upstream `sign`'s randomizer is `R0 + c` with this `c`, the digest at `c` is a codeword, and
/// the next counter from `c + 1` is a later one whose digest is a codeword too.
#[test]
fn find_agrees_with_upstream_sign() {
    let (dir, tree, seed, prf, pp) = key("search");
    let pk = tree.pubkey();
    let sk = LeanXmssExpandedSecretKey::pruned(&seed, 10).unwrap();
    assert_eq!(pp, *internals::pk_public_param(&sk.public_key()));
    for k in 0u32..50 {
        let m: Message = core::array::from_fn(|i| (i as u32 * 7 + 3 * k) as u8);
        let e = 7 * k;
        let r0 = r0_of(&prf, &pp, e, &m);
        let c = find(pk, e, &m, &r0, 0).unwrap();
        let sig = lean_xmss::sign(&sk, &m, e);
        let r = internals::sig_randomizer(&sig);
        assert_eq!(randomizer_plus(&r0, c), *r, "message {k}");
        assert_eq!((int(&r[4..]).wrapping_sub(int(&r0[4..])) as u64) & ((1 << 21) - 1), u64::from(c), "message {k}");
        assert!(internals::codeword(&internals::message_digest(r, &pp, &pk.root, e, &m)).is_some());
        let next = find(pk, e, &m, &r0, c + 1).unwrap();
        assert!(next > c, "message {k}");
        let r_next = randomizer_plus(&r0, next);
        assert!(internals::codeword(&internals::message_digest(&r_next, &pp, &pk.root, e, &m)).is_some());
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The wrap at 2^160: from `R0 = 2^160 - 1` the randomizer of counter `c` is the 20-byte big-endian `c - 1`, written
/// so here; its digest is a codeword, those of all smaller counters are not.
#[test]
fn randomizer_wraps_at_2_160() {
    let (dir, tree, _seed, _prf, pp) = key("wrap");
    let pk = tree.pubkey();
    let (e, m) = (5u32, [0x5au8; 40]);
    let r0 = [0xffu8; 20];
    let c = find(pk, e, &m, &r0, 0).unwrap();
    assert!(c >= 1, "counter 0 would need the all-ones randomizer to be a codeword");
    let mut r = [0u8; 20];
    r[4..].copy_from_slice(&u128::from(c - 1).to_be_bytes());
    assert_eq!(randomizer_plus(&r0, c), r);
    assert!(internals::codeword(&internals::message_digest(&r, &pp, &pk.root, e, &m)).is_some());
    for smaller in 0..c {
        let mut other = [0xffu8; 20];
        if smaller >= 1 {
            other = [0; 20];
            other[4..].copy_from_slice(&u128::from(smaller - 1).to_be_bytes());
        }
        assert!(internals::codeword(&internals::message_digest(&other, &pp, &pk.root, e, &m)).is_none(), "{smaller}");
    }
    let mut base = [0u8; 20];
    base[3] = 7;
    base[4..].fill(0xff);
    let mut carried = [0u8; 20];
    carried[3] = 8;
    assert_eq!(randomizer_plus(&base, 1), carried, "the 128-bit word carries into the 32-bit one");
    std::fs::remove_dir_all(&dir).unwrap();
}
