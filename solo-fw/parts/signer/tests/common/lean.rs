//! `Lean` over the upstream crates (`lean_xmss::internals`, `keccak256`), `digits_again` and the second path of
//! `r0` through `keccak256::Hasher`; faults a test switches on; the test tree.
use super::*;
use keccak256::{hash, hash_secret, path_fold, shake256, truncate, Hasher};
use lean_xmss::internals::*;
use solo_api::*;
use solo_api::{N, V};
use std::cell::RefCell;

/// Faults a test switches on, one at a time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fault {
    #[default]
    None,
    /// `r0` finds nothing.
    R0None,
    /// `digits_again` says other digits.
    DigitsAgain,
    /// `digits_again` says other digits for `c` = 0 only: how Finish asks over the `R` that leaves.
    DigitsSent,
    /// `param` says another `P`.
    Param,
    /// `open` opens the chains wrong.
    Values,
    /// The array `open` got loses one from a digit and stays so: `leaf` on the same array sees it too. The array itself
    /// is untouched, so a copy of it taken after `open` would not show the fault here, as it would on the board.
    DigitLowered,
    /// `digits` finds no codeword: a `POP` search that runs out of counters below `Q`.
    NoDigits,
}

#[derive(Default)]
pub struct LeanInner {
    pub fault: Fault,
    /// `r0` answers this instead of computing.
    pub r0: Option<Node>,
    /// Under `DigitLowered`: where the array `open` got lies.
    lowered: Option<*const [u8; V]>,
}

/// `digits` with one taken from its first digit above 0.
fn lower(digits: &[u8; V]) -> [u8; V] {
    let mut out = *digits;
    *out.iter_mut().find(|d| **d > 0).expect("the digits sum to 160") -= 1;
    out
}

/// What a test holds.
#[derive(Clone, Default)]
pub struct LeanHandle(Rc<RefCell<LeanInner>>);

impl LeanHandle {
    pub fn set_fault(&self, fault: Fault) {
        let mut inner = self.0.borrow_mut();
        inner.fault = fault;
        inner.lowered = None;
    }

    pub fn set_r0(&self, r0: Node) {
        self.0.borrow_mut().r0 = Some(r0);
    }
}

/// The leanXMSS steps, as upstream computes them.
pub struct Lean {
    inner: LeanHandle,
    events: Events,
}

impl Lean {
    pub fn new(inner: LeanHandle, events: Events) -> Self {
        Self { inner, events }
    }
}

/// `R = base + c` mod 2^160, big endian, as upstream's private `randomizer_plus`.
pub fn plus(base: &Node, c: u32) -> Node {
    let (high, low) = base.split_first_chunk::<4>().expect("20 bytes");
    let low = u128::from_be_bytes(*low.first_chunk::<16>().expect("16 bytes"));
    let (low, carry) = low.overflowing_add(u128::from(c));
    let high = u32::from_be_bytes(*high).wrapping_add(u32::from(carry));
    let mut r = [0u8; N];
    r[..4].copy_from_slice(&high.to_be_bytes());
    r[4..].copy_from_slice(&low.to_be_bytes());
    r
}

/// Leaves `0..=2^b - 1`.
pub fn leaves(b: u8) -> core::ops::RangeInclusive<u32> {
    if b < 32 { 0..=((1u64 << b) - 1) as u32 } else { 0..=u32::MAX }
}

/// The chain starts of key `e`: SHAKE256 of `P | ADRSc(WOTS_PRF, e) | S`, read to 80 values.
pub fn secrets(p: &Node, seed: &[u8; 32], e: u32) -> [Node; V] {
    let mut out = [0u8; V * N];
    shake256(&[p, &adrs(keccak256::ADRS_WOTS_PRF, e, 0, 0), seed], &mut out);
    core::array::from_fn(|i| out[i * N..(i + 1) * N].try_into().expect("20 bytes"))
}

/// The first randomizer as upstream defines it: `Trunc_n(Keccak-256(SK.prf | P | FRAME | M | BE32(e)))`.
pub fn r0_of(seed: &[u8; 32], b: u8, m: &Message, e: u32) -> Node {
    let (p, prf) = key_values(seed, &leaves(b));
    truncate::<N>(hash_secret(&[&prf, &p, &FRAME, m, &e.to_be_bytes()]))
}

/// `SK.prf` of the key of `seed` and `b`.
pub fn prf_of(seed: &[u8; 32], b: u8) -> [u8; 32] {
    key_values(seed, &leaves(b)).1
}

/// The leaf hash of key `e` from the seed alone: every chain walked to its end.
pub fn full_leaf(p: &Node, seed: &[u8; 32], e: u32) -> Node {
    let secrets = secrets(p, seed, e);
    let ends = core::array::from_fn(|i| chain(p, e, i, 0, CHAIN_LEN - 1, secrets[i]));
    wots_pk(p, e, &ends)
}

impl solo_api::seams::Lean for Lean {
    fn climb(&self, p: &Node, e: u32, leaf: &Node, path: &[Node; H]) -> Node {
        self.events.log(format!("climb {e}"));
        path_fold(*leaf, e as usize, path, |level, j, children| node(p, level, j as u32, children))
    }

    fn r0(&self, prf: &[u8; 32], p: &Node, m: &Message, e: u32) -> Option<Node> {
        self.events.log(format!("r0 {e}"));
        let inner = self.inner.0.borrow();
        if inner.fault == Fault::R0None {
            return None;
        }
        if let Some(r0) = inner.r0 {
            return Some(r0);
        }
        // `Trunc_n(Keccak-256(SK.prf | P | FRAME | M | BE32(e)))`, once in one call, once streamed.
        let one = truncate::<N>(hash_secret(&[prf, p, &FRAME, m, &e.to_be_bytes()]));
        let mut hasher = Hasher::new();
        for part in [prf.as_slice(), p, &FRAME, m, &e.to_be_bytes()] {
            hasher.update(part);
        }
        let two = truncate::<N>(hasher.finalize());
        (one == two).then_some(one)
    }

    fn digits(&self, pk: &PublicKey, e: u32, m: &Message, r0: &Node, c: u32) -> Option<[u8; V]> {
        self.events.log("digits");
        if self.inner.0.borrow().fault == Fault::NoDigits {
            return None;
        }
        codeword(&hash(&digest_input(&plus(r0, c), &pk.p, &pk.root, e, m)))
    }

    fn digits_again(&self, pk: &PublicKey, e: u32, m: &Message, r0: &Node, c: u32) -> Option<[u8; V]> {
        self.events.log("digits_again");
        let mut hasher = Hasher::new();
        hasher.update(&digest_input(&plus(r0, c), &pk.p, &pk.root, e, m));
        let mut digits = codeword(&hasher.finalize())?;
        let fault = self.inner.0.borrow().fault;
        if fault == Fault::DigitsAgain || (fault == Fault::DigitsSent && c == 0) {
            digits[0] ^= 1;
        }
        Some(digits)
    }

    fn param(&self, seed: &[u8; 32], b: u8) -> Node {
        self.events.log("param");
        let mut p = key_values(seed, &leaves(b)).0;
        if self.inner.0.borrow().fault == Fault::Param {
            p[0] ^= 1;
        }
        p
    }

    fn prf(&self, seed: &[u8; 32], b: u8) -> [u8; 32] {
        self.events.log("prf");
        key_values(seed, &leaves(b)).1
    }

    fn open(&self, seed: &[u8; 32], p: &Node, e: u32, digits: &[u8; V], values: &mut [Node; V]) {
        self.events.log(format!("lean.open {e}"));
        let mut used = *digits;
        if self.inner.0.borrow().fault == Fault::DigitLowered {
            self.inner.0.borrow_mut().lowered = Some(digits);
            used = lower(digits);
        }
        let secrets = secrets(p, seed, e);
        for (i, (value, (digit, secret))) in values.iter_mut().zip(used.iter().zip(secrets)).enumerate() {
            *value = chain(p, e, i, 0, usize::from(*digit), secret);
        }
        if self.inner.0.borrow().fault == Fault::Values {
            values[0][0] ^= 1;
        }
    }

    fn leaf(&self, p: &Node, e: u32, digits: &[u8; V], values: &[Node; V]) -> Node {
        self.events.log("leaf");
        let same = self.inner.0.borrow().lowered.is_some_and(|at| core::ptr::eq(at, digits));
        let used = if same { lower(digits) } else { *digits };
        wots_pk(p, e, &chain_ends(p, e, &used, values))
    }

    fn leaf_from_seed(&self, seed: &[u8; 32], p: &Node, e: u32) -> Node {
        self.events.log(format!("leaf_from_seed {e}"));
        full_leaf(p, seed, e)
    }

    fn mask(&self, computed: &Node, sealed: &Node, signature: &mut [u8; SIG_LEN]) {
        self.events.log("mask");
        if computed == sealed {
            return;
        }
        let (mut a, mut b) = ([0u8; SIG_LEN], [0u8; SIG_LEN]);
        shake256(&[computed], &mut a);
        shake256(&[sealed], &mut b);
        signature.iter_mut().zip(a.iter().zip(&b)).for_each(|(s, (a, b))| *s ^= a ^ b);
    }
}

/// The 64 real leaves a test tree has in each block: 0 to 63, and `GENERAL_START` on.
pub const TREE_LEAVES: u32 = 64;

/// The fixed sibling at level `z` above a subtree, the same for every leaf of the subtree.
fn upper(z: usize) -> Node {
    core::array::from_fn(|k| (z as u8).wrapping_mul(7).wrapping_add((k as u8).wrapping_mul(13)))
}

/// Climb `leaf` at `e` by `path` for `levels` steps.
fn climb_to(p: &Node, e: u32, mut hash: Node, path: &[Node; H], levels: usize) -> Node {
    for z in 0..levels {
        let children = if (e >> z) & 1 == 0 { [hash, path[z]] } else { [path[z], hash] };
        hash = node(p, z + 1, e >> (z + 1), &children);
    }
    hash
}

/// Levels 1 to 6 of a 64-leaf block starting at `start`.
fn subtree(p: &Node, start: u32, leaves: &[Node; TREE_LEAVES as usize]) -> Vec<Vec<Node>> {
    let mut levels = Vec::new();
    let mut below = leaves.to_vec();
    while below.len() > 1 {
        let z = levels.len() + 1;
        below = below
            .chunks_exact(2)
            .enumerate()
            .map(|(k, pair)| node(p, z, (start >> z) + k as u32, &[pair[0], pair[1]]))
            .collect();
        levels.push(below.clone());
    }
    levels
}

/// A test tree: `P` from `key_values(seed, 0..=2^21-1)`, 64 real leaves at 0 to 63 and 64 from `GENERAL_START` on,
/// filler siblings from level 6 to 19; at level 20 the two blocks are each other's sibling. The root is what they
/// climb to, so `lean_xmss::verify` accepts under it.
pub struct Tree {
    pub seed: [u8; 32],
    pub p: Node,
    pub root: Node,
    leaves: [Node; TREE_LEAVES as usize],
    /// Levels 1 to 6 of the duty subtree; `levels[z - 1]` holds node `(GENERAL_START >> z) + k` at `k`.
    levels: Vec<Vec<Node>>,
    low: [Node; TREE_LEAVES as usize],
    low_levels: Vec<Vec<Node>>,
    /// The two nodes at level 20: `[low block, duty block]`.
    at20: [Node; 2],
}

impl Tree {
    pub fn new(seed: [u8; 32]) -> Self {
        let p = key_values(&seed, &(0..=((1u64 << 21) - 1) as u32)).0;
        let leaves = core::array::from_fn(|i| full_leaf(&p, &seed, GENERAL_START + i as u32));
        let low = core::array::from_fn(|i| full_leaf(&p, &seed, i as u32));
        let levels = subtree(&p, GENERAL_START, &leaves);
        let low_levels = subtree(&p, 0, &low);
        let mut tree = Self { seed, p, root: [0; N], leaves, levels, low, low_levels, at20: [[0; N]; 2] };
        let low_path = tree.low_path(0);
        let duty_path = tree.path(0);
        tree.at20 = [climb_to(&p, 0, tree.low[0], &low_path, 20), climb_to(&p, GENERAL_START, tree.leaves[0], &duty_path, 20)];
        tree.root = path_fold(tree.leaves[0], GENERAL_START as usize, &tree.path(0), |l, j, c| node(&p, l, j as u32, c));
        tree
    }

    /// The hash of leaf `i`, `GENERAL_START + i`.
    pub fn leaf(&self, i: u32) -> Node {
        self.leaves[i as usize]
    }

    /// The authentication path of leaf `i`, `GENERAL_START + i`.
    pub fn path(&self, i: u32) -> [Node; H] {
        core::array::from_fn(|z| match z {
            0 => self.leaves[(i ^ 1) as usize],
            z if z < 6 => self.levels[z - 1][((i >> z) ^ 1) as usize],
            20 => self.at20[0],
            _ => upper(z),
        })
    }

    /// The hash of occasional leaf `e`, `0..64`.
    pub fn low_leaf(&self, e: u32) -> Node {
        self.low[e as usize]
    }

    /// The authentication path of occasional leaf `e`, `0..64`.
    pub fn low_path(&self, e: u32) -> [Node; H] {
        core::array::from_fn(|z| match z {
            0 => self.low[(e ^ 1) as usize],
            z if z < 6 => self.low_levels[z - 1][((e >> z) ^ 1) as usize],
            20 => self.at20[1],
            _ => upper(z),
        })
    }

    pub fn pubkey(&self) -> PublicKey {
        PublicKey { p: self.p, root: self.root }
    }

    /// Whether `signature` signs `m` under this tree, by upstream's `verify`.
    pub fn verifies(&self, m: &Message, signature: &[u8; SIG_LEN]) -> bool {
        let mut bytes = [0u8; 40];
        bytes[..N].copy_from_slice(&self.p);
        bytes[N..].copy_from_slice(&self.root);
        let (pk, sig) = (lean_xmss::LeanXmssPublicKey::from_bytes(&bytes), lean_xmss::LeanXmssSignature::from_bytes(signature));
        lean_xmss::verify(&pk, m, &sig)
    }
}

/// The least `c` below `Q` whose `R0 + c` makes the digest of `m` at leaf `e` a codeword, by upstream's digest
/// input and codeword: what the host grinds for before Finish.
pub fn grind(pk: &PublicKey, m: &Message, e: u32, r0: &Node) -> u32 {
    const BATCH: u32 = 64;
    let template = digest_input(&[0; N], &pk.p, &pk.root, e, m);
    for first in (0..Q).step_by(BATCH as usize) {
        let n = (Q - first).min(BATCH);
        let inputs: Vec<u8> = (first..first + n)
            .flat_map(|c| {
                let mut input = template;
                input[..N].copy_from_slice(&plus(r0, c));
                input
            })
            .collect();
        let mut digests = vec![[0u8; keccak256::OUT_LEN]; n as usize];
        keccak256::hash_many(&inputs, template.len(), digests.as_flattened_mut());
        if let Some(c) = (first..).zip(&digests).find_map(|(c, d)| codeword(d).map(|_| c)) {
            return c;
        }
    }
    panic!("no codeword below Q");
}
