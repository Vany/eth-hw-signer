//! What the tests share: the vectors of testdata, the host's search for `c` and a RAM store that notes the order.
use lean_core::*;
use lean_xmss::internals::{codeword, digest_input, wots_leaf, DIGEST_INPUT_LEN};
use std::cell::Cell;

pub const KEY: &str = include_str!("../../testdata/key.txt");

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len() / 2)
        .map(|k| u8::from_str_radix(&s[2 * k..2 * k + 2], 16).unwrap())
        .collect()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct Vector {
    pub e: u32,
    pub m: Message,
    pub randomizer: Node,
    pub values: [Node; 80],
    pub path: [Node; 32],
    pub sig: [u8; SIG_LEN],
}

/// The 4 lines of testdata/vectors.txt, read as upstream lays a signature out.
pub fn vectors() -> Vec<Vector> {
    include_str!("../../testdata/vectors.txt")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(words[0], "SIG");
            let sig: [u8; SIG_LEN] = unhex(words[3]).try_into().unwrap();
            let e = u32::from_be_bytes(sig[..4].try_into().unwrap());
            assert_eq!(e.to_string(), words[1]);
            let m: Message = unhex(words[2]).try_into().unwrap();
            let (randomizer, rest) = sig[4..].split_first_chunk::<20>().unwrap();
            let (values, path) = rest.split_at(80 * 20);
            Vector {
                e,
                m,
                randomizer: *randomizer,
                values: core::array::from_fn(|i| values[20 * i..20 * i + 20].try_into().unwrap()),
                path: core::array::from_fn(|i| path[20 * i..20 * i + 20].try_into().unwrap()),
                sig,
            }
        })
        .collect()
}

/// `P` of the compiled public key.
pub fn p() -> Node {
    PUBLIC_KEY[..20].try_into().unwrap()
}

/// The root of the compiled public key.
pub fn root() -> Node {
    PUBLIC_KEY[20..].try_into().unwrap()
}

/// The leaf hash the vector's path belongs to: upstream `wots_leaf` over the vector's own randomizer and chain
/// values, the leaf a host's tree holds.
pub fn leaf_hash(v: &Vector) -> Node {
    wots_leaf(&p(), &root(), v.e, &v.m, &v.randomizer, &v.values).unwrap()
}

/// `base + c` modulo `2^160`, big endian: the tests' own arithmetic, as a host adds.
pub fn plus(base: &Node, c: u32) -> Node {
    let (low, carry) = u128::from_be_bytes(base[4..].try_into().unwrap()).overflowing_add(u128::from(c));
    let high = u32::from_be_bytes(base[..4].try_into().unwrap()).wrapping_add(u32::from(carry));
    let mut out = [0; 20];
    out[..4].copy_from_slice(&high.to_be_bytes());
    out[4..].copy_from_slice(&low.to_be_bytes());
    out
}

/// Whether the digits of the digest under `R0 + c` sum to `T`: upstream's `codeword`.
pub fn is_codeword(e: u32, m: &Message, r0: &Node, c: u32) -> bool {
    let digest = keccak256::hash(&digest_input(&plus(r0, c), &p(), &root(), e, m));
    codeword(&digest).is_some()
}

/// The least `c` below [`C_LIMIT`] that is a codeword: the host's search, with upstream's batched hash.
pub fn least_c(e: u32, m: &Message, r0: &Node) -> u32 {
    let template = digest_input(&[0; 20], &p(), &root(), e, m);
    (0..C_LIMIT)
        .step_by(64)
        .find_map(|first| {
            let inputs: Vec<[u8; DIGEST_INPUT_LEN]> = (first..first + 64)
                .map(|c| {
                    let mut input = template;
                    input[..20].copy_from_slice(&plus(r0, c));
                    input
                })
                .collect();
            let mut digests = vec![[0u8; 32]; 64];
            keccak256::hash_many(inputs.as_flattened(), DIGEST_INPUT_LEN, digests.as_flattened_mut());
            (first..).zip(digests).find_map(|(c, d)| codeword(&d).map(|_| c))
        })
        .unwrap()
}

/// A counter near the least one whose digits do not sum: the least one less one, or the first one above it.
pub fn not_a_codeword(v: &Vector, r0: &Node, c: u32) -> u32 {
    if c > 0 {
        assert!(!is_codeword(v.e, &v.m, r0, c - 1));
        return c - 1;
    }
    (1..).find(|k| !is_codeword(v.e, &v.m, r0, *k)).unwrap()
}

/// How a commit breaks: the store answers `None`, or reads back to other bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Fail,
    Corrupt,
}

/// What the fake store saw, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Commit,
    R0,
    Signature,
}

/// A store in RAM whose clock advances by one more at each look (so no two phases look alike), and can break one commit.
#[derive(Default)]
pub struct Ram {
    pub store: Vec<[u8; RECORD_LEN]>,
    pub events: Vec<Event>,
    pub commits: usize,
    /// The commit, counted from 0, that breaks.
    pub broken: Option<(usize, Fault)>,
    clock: Cell<u32>,
    looks: Cell<u32>,
}

impl Ram {
    /// A store whose commit `at`, counted from 0, breaks.
    pub fn breaking(at: usize, fault: Fault) -> Self {
        Self {
            broken: Some((at, fault)),
            ..Default::default()
        }
    }
}

impl Platform for Ram {
    fn cycles(&self) -> u32 {
        self.looks.set(self.looks.get() + 1);
        self.clock.set(self.clock.get().wrapping_add(self.looks.get()));
        self.clock.get()
    }

    fn commit(&mut self, record: &[u8; RECORD_LEN]) -> Option<[u8; RECORD_LEN]> {
        let index = self.commits;
        self.commits += 1;
        self.events.push(Event::Commit);
        match self.broken {
            Some((at, Fault::Fail)) if at == index => None,
            Some((at, Fault::Corrupt)) if at == index => {
                self.store.push(*record);
                let mut read_back = *record;
                read_back[RECORD_LEN - 1] ^= 1;
                Some(read_back)
            }
            _ => {
                self.store.push(*record);
                Some(*record)
            }
        }
    }
}

/// `begin` on a vector, the store noting when R0 is released.
pub fn begin(signer: &mut Signer, ram: &mut Ram, v: &Vector) -> Result<(Node, BeginCycles), Refusal> {
    let reply = signer.begin(ram, v.e, &v.m, &leaf_hash(v), &v.path);
    if reply.is_ok() {
        ram.events.push(Event::R0);
    }
    reply
}

/// `finish` on a vector, the store noting when a signature is released.
pub fn finish(signer: &mut Signer, ram: &mut Ram, v: &Vector, c: u32, out: &mut [u8; SIG_LEN]) -> Result<FinishCycles, Refusal> {
    let reply = signer.finish(ram, v.e, &v.m, c, out);
    if reply.is_ok() {
        ram.events.push(Event::Signature);
    }
    reply
}
