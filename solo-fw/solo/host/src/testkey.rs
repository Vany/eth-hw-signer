//! A public test key and its trees, remakeable from a name (§5.2): anyone can redo the key, so a board that
//! holds it is good for trying it, and for trying to cheat it, never for anything else.
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::ops::RangeInclusive;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::thread;

use lean_vrf::{VrfKey, VrfProof, VrfValue};
use lean_xmss::internals::{self, chain_ends, key_values, node, wots_pk, ADRS_WOTS_PRF, V};
use lean_xmss::LeanXmssExpandedSecretKey;
use solo_api::records::{LeafRange, Network};
use solo_api::wire::{Act, Fee};
use solo_api::{KeyId, Node, PublicKey, H, N};

use crate::{hex, unhex};

/// The tree height the library also allows, for the tests; the command line takes 21 to 26, as the duty leaves
/// start at `GENERAL_START = 2^20` (ERC-8570 GENERAL).
pub const B_TEST: u8 = 10;
/// Slots per VRF secret batch, and per record of `vrf.bin`.
const BATCH: u64 = 1024;
/// The upper siblings a block body carries: levels 10 to 31.
const UPPER: usize = H - 10;
const UPPER_BYTES: usize = UPPER * 40;
const KEY_FILE: &str = "key.txt";
const TREE_FILE: &str = "tree.bin";
const TOP_FILE: &str = "top.bin";
const VRF_FILE: &str = "vrf.bin";
/// The host's own watch over "one message per leaf", beside the key; nothing ever shortens or deletes it.
pub const TRANSCRIPT: &str = "transcript.txt";
/// Nodes per buffer: each thread writes its own slice of it.
const CHUNK: usize = 1 << 16;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Bad(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "the file: {e}"),
            Error::Bad(m) => write!(f, "{m}"),
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// The tree heights this host builds; checked before any shift by `b`.
pub fn check_b(b: u8) -> Result<(), Error> {
    if b == B_TEST || (21..=26).contains(&b) {
        return Ok(());
    }
    Err(Error::Bad(format!("b {b} is neither the tests' 10 nor 21 to 26")))
}

/// The three equal leaf ranges of a tree of `2^b` leaves (§5.3): each copy of the key gets one, and no two copies
/// share a leaf. `size = (2^b - 2^20) / 3` rounded down, range `i` = `[2^20 + i size, 2^20 + (i + 1) size - 1)`: one leaf
/// between two ranges stays unused, so that a floor (`hi` of a used-up range too) never belongs to two. `None` below
/// 21, where the duty leaves haven't started.
pub fn ranges(b: u8) -> Option<[LeafRange; 3]> {
    let size = 1u64.checked_shl(u32::from(b))?.checked_sub(1 << 20)? / 3;
    let range = |i: u64| Some(LeafRange { lo: u32::try_from((1 << 20) + i * size).ok()?, hi: (1 << 20) + (i + 1) * size - 1 });
    Some([range(0)?, range(1)?, range(2)?]).filter(|_| size > 0)
}

/// The key's seed: one seed never makes two trees, as `b` is hashed in.
pub fn seed(name: &str, b: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    keccak256::shake256(&[b"solo TEST xmss, never for use", &[b], name.as_bytes()], &mut out);
    out
}

pub fn vrf_seed(name: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    keccak256::shake256(&[b"solo TEST vrf, never for use", name.as_bytes()], &mut out);
    out
}

/// The test network a test key is imported for.
pub fn test_network() -> Network {
    let mut root = [0u8; 32];
    keccak256::shake256(&[b"solo TEST network"], &mut root);
    Network { genesis_validators_root: root, chain_id: 0x534F_4C4F, genesis_time: 0 }
}

/// `P | root`, as `key.txt` and the board carry it.
pub fn pubkey_bytes(pk: &PublicKey) -> [u8; 40] {
    let mut out = [0u8; 40];
    out[..N].copy_from_slice(&pk.p);
    out[N..].copy_from_slice(&pk.root);
    out
}

/// Makes the key directory: `tree.bin`, `top.bin`, `vrf.bin`, then `key.txt` last, as the sign that all is there.
/// Refuses a directory that holds a key or a transcript.
pub fn keygen(dir: &Path, name: &str, b: u8, slots: RangeInclusive<u32>) -> Result<(), Error> {
    check_b(b)?;
    if name.is_empty() || name.bytes().any(|c| c.is_ascii_control() || c == b'=') {
        return Err(Error::Bad("a key name is not empty and has no '=' or control byte".into()));
    }
    let (first, last) = (u64::from(*slots.start()), u64::from(*slots.end()));
    if first % BATCH != 0 || (last + 1) % BATCH != 0 {
        return Err(Error::Bad(format!("the VRF range must consist of whole batches of {BATCH} slots")));
    }
    fs::create_dir_all(dir)?;
    for file in [KEY_FILE, TRANSCRIPT] {
        if dir.join(file).exists() {
            return Err(Error::Bad(format!("{} holds {file}: keygen never replaces a key or a transcript", dir.display())));
        }
    }
    let seed = seed(name, b);
    let last = u32::try_from(last).map_err(|_| Error::Bad("the last slot is above 2^32 - 1".into()))?;
    let vrf = VrfKey::pruned(vrf_seed(name), *slots.start()..=last).ok_or(Error::Bad("an empty VRF range".into()))?;
    let slots = *slots.start()..=last;
    let leaves = 1usize << b;
    let p = key_values(&seed, &(0..=leaves as u32 - 1)).0;
    let tree = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(dir.join(TREE_FILE))?;
    build_tree(&tree, &p, &seed, b)?;
    let top = top_nodes(&seed, b, &p, &root_of(&tree, leaves)?)?;
    fs::write(dir.join(TOP_FILE), top.0.as_flattened())?;
    write_vrf(&mut File::create(dir.join(VRF_FILE))?, &vrf, slots)?;
    let mut text = format!(
        "name={name}\nb={b}\npubkey={}\nvrf_root={}\nvrf_slots={} {}\n",
        hex(&top.1),
        hex(&vrf.root()),
        first,
        last
    );
    for (i, range) in ranges(b).into_iter().flatten().enumerate() {
        text.push_str(&format!("range {} {} {}\n", i + 1, range.lo, range.hi));
    }
    fs::write(dir.join(KEY_FILE), text)?;
    Ok(())
}

/// The node at level `b`, the last of `tree.bin`.
fn root_of(tree: &File, leaves: usize) -> Result<Node, Error> {
    let mut out = [0u8; N];
    tree.read_exact_at(&mut out, ((2 * leaves - 2) * N) as u64)?;
    Ok(out)
}

/// Index of node `j` at `level` of a tree of `2^b` leaves: level 0 first, then level 1, ... up to the single node
/// at level `b`. Level `L` starts after the `2^L - 1` levels below it, `2^(b - L + 1)` nodes each at the first.
fn node_index(b: usize, level: usize, j: usize) -> u64 {
    (((1usize << level) - 1) * (1usize << (b - level + 1)) + j) as u64
}

/// `tree.bin`: the leaves from the seed, one thread per core over its own slice; each level from the one below.
fn build_tree(out: &File, p: &[u8; N], seed: &[u8; 32], height: u8) -> Result<(), Error> {
    let b = usize::from(height);
    let leaves = 1usize << b;
    let threads = thread::available_parallelism().map_or(1, |n| n.get());
    for first in (0..leaves).step_by(CHUNK) {
        let mut buf = vec![0u8; CHUNK.min(leaves - first) * N];
        parallel(&mut buf, threads, |slice, start| {
            for (k, out) in slice.chunks_exact_mut(N).enumerate() {
                out.copy_from_slice(&leaf_hash(p, seed, (first + start + k) as u32));
            }
            Ok(())
        })?;
        out.write_all_at(&buf, node_index(b, 0, first) * N as u64)?;
    }
    for level in 1..=b {
        let count = leaves >> level;
        for first in (0..count).step_by(CHUNK) {
            let mut children = vec![0u8; 2 * CHUNK.min(count - first) * N];
            out.read_exact_at(&mut children, node_index(b, level - 1, 2 * first) * N as u64)?;
            let mut buf = vec![0u8; children.len() / 2];
            parallel(&mut buf, threads, |slice, start| {
                for (k, out) in slice.chunks_exact_mut(N).enumerate() {
                    let pair = children.chunks_exact(2 * N).nth(start + k).ok_or(Error::Bad("a tree chunk".into()))?;
                    let (left, right) = pair.split_at(N);
                    let children = [bytes_node(left)?, bytes_node(right)?];
                    out.copy_from_slice(&node(p, level, (first + start + k) as u32, &children));
                }
                Ok(())
            })?;
            out.write_all_at(&buf, node_index(b, level, first) * N as u64)?;
        }
    }
    Ok(())
}

/// Runs `f` over disjoint slices of `buf`, one thread per core; `start` is the first node of a slice.
fn parallel(buf: &mut [u8], threads: usize, f: impl Fn(&mut [u8], usize) -> Result<(), Error> + Sync + Send) -> Result<(), Error> {
    let per = (buf.len() / N).div_ceil(threads).max(1);
    let mut joined = Vec::new();
    thread::scope(|s| {
        let handles: Vec<_> = buf
            .chunks_mut(per * N)
            .enumerate()
            .map(|(k, slice)| {
                let f = &f;
                s.spawn(move || f(slice, k * per))
            })
            .collect();
        joined.extend(handles.into_iter().map(|h| h.join()));
    });
    joined.into_iter().try_for_each(|r| match r {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(Error::Bad("a tree thread panicked".into())),
    })
}

fn bytes_node(bytes: &[u8]) -> Result<Node, Error> {
    bytes.try_into().map_err(|_| Error::Bad("a node isn't 20 bytes".into()))
}

/// The Merkle leaf of key `e`: the chain starts SHAKE256 gives, three steps each, then the one-time public key.
/// `chain_ends` from digit 0 is `chain(.., 0, 3, start)` of every chain, each step one batch over the 80 chains.
fn leaf_hash(p: &[u8; N], seed: &[u8; 32], e: u32) -> Node {
    let mut starts = [[0u8; N]; V];
    keccak256::shake256(&[p, &internals::adrs(ADRS_WOTS_PRF, e, 0, 0), seed], starts.as_flattened_mut());
    wots_pk(p, e, &chain_ends(p, e, &[0; V], &starts))
}

/// The nodes above level `b` and the public key, from one upstream signature at leaf 0. Harmless: the signature is
/// thrown away and the key is a public test key. The check that they climb to the upstream root makes keygen fail
/// rather than write a `top.bin` that isn't the key's.
fn top_nodes(seed: &[u8; 32], b: u8, p: &[u8; N], level_b: &Node) -> Result<(Vec<Node>, [u8; 40]), Error> {
    let sk = LeanXmssExpandedSecretKey::pruned(seed, u32::from(b)).ok_or(Error::Bad(format!("no tree of height {b}")))?;
    let pk = sk.public_key();
    let signature = lean_xmss::sign(&sk, &[0; 40], 0);
    let top: Vec<Node> = internals::sig_path(&signature)[b as usize..].to_vec();
    // `path_fold` numbers the siblings from 1; the first of `top` is at level `b`.
    let root = keccak256::path_fold(*level_b, 0, &top, |level, j, children| node(p, usize::from(b) + level, j as u32, children));
    if root != *internals::pk_root(&pk) {
        return Err(Error::Bad("the nodes above level b don't climb to the upstream root".into()));
    }
    Ok((top, pubkey_bytes(&PublicKey { p: *p, root: *internals::pk_root(&pk) })))
}

/// `vrf.bin`: per secret batch of the range, the 22 upper siblings every slot of it shares.
fn write_vrf(out: &mut File, vrf: &VrfKey, slots: RangeInclusive<u32>) -> Result<(), Error> {
    for batch in (u64::from(*slots.start())..=u64::from(*slots.end())).step_by(BATCH as usize) {
        let proof: VrfProof = vrf.proof(batch as u32).ok_or(Error::Bad("a batch outside the range".into()))?;
        for value in &proof[11..] {
            out.write_all(value)?;
        }
    }
    Ok(())
}

/// A key directory: the header of `key.txt` in memory, every node read where it lies.
pub struct Tree {
    dir: PathBuf,
    name: String,
    b: u8,
    pubkey: PublicKey,
    vrf_root: VrfValue,
    vrf_slots: RangeInclusive<u32>,
    /// The three leaf ranges `key.txt` names; `None` for the tests' `b = 10`.
    ranges: Option<[LeafRange; 3]>,
    tree: File,
    top: File,
    vrf: File,
}

/// One `range <i> <lo> <hi>` line, numbered as expected.
fn parse_range(line: &str, number: usize) -> Option<LeafRange> {
    let mut words = line.split(' ');
    let range = match (words.next(), words.next(), words.next(), words.next(), words.next()) {
        (Some("range"), Some(n), Some(lo), Some(hi), None) if n == number.to_string() => Some((lo, hi)),
        _ => None,
    };
    let (lo, hi) = range?;
    Some(LeafRange { lo: lo.parse().ok()?, hi: hi.parse().ok()? })
}

/// The `range` lines: three, numbered 1, 2, 3 in order, or none.
fn range_lines(text: &str) -> Result<Option<[LeafRange; 3]>, Error> {
    let lines: Vec<&str> = text.lines().filter(|line| line.starts_with("range ")).collect();
    let mut out = [LeafRange { lo: 0, hi: 0 }; 3];
    for (i, (line, range)) in lines.iter().zip(out.iter_mut()).enumerate() {
        *range = parse_range(line, i + 1).ok_or_else(|| Error::Bad(format!("{KEY_FILE} has a range line that isn't 'range {} <lo> <hi>': {line}", i + 1)))?;
    }
    match lines.as_slice() {
        [] => Ok(None),
        [_, _, _] => Ok(Some(out)),
        _ => Err(Error::Bad(format!("{KEY_FILE} has {} range lines, not three", lines.len()))),
    }
}

fn field<'a>(text: &'a str, name: &str) -> Result<&'a str, Error> {
    let mut lines = text.lines().filter(|line| line.starts_with(&format!("{name}=")));
    let value = lines.next().and_then(|line| line.split_once('=')).map(|(_, v)| v);
    match (value, lines.next()) {
        (Some(v), None) => Ok(v),
        _ => Err(Error::Bad(format!("{KEY_FILE} needs exactly one {name}= line"))),
    }
}

fn sized(file: &File, len: usize, name: &str) -> Result<(), Error> {
    match file.metadata() {
        Ok(m) if m.len() == len as u64 => Ok(()),
        Ok(m) => Err(Error::Bad(format!("{name} has {} bytes, not {len}", m.len()))),
        Err(e) => Err(e.into()),
    }
}

fn read_node(file: &File, index: usize) -> Result<Node, Error> {
    let mut out = [0u8; N];
    file.read_exact_at(&mut out, index as u64 * N as u64)?;
    Ok(out)
}

impl Tree {
    /// Reads the header and checks the three files' sizes against it.
    pub fn open(dir: &Path) -> Result<Self, Error> {
        let key = dir.join(KEY_FILE);
        let text = fs::read_to_string(&key).map_err(|e| Error::Bad(format!("{}: {e}", key.display())))?;
        let b: u8 = field(&text, "b")?.parse().map_err(|_| Error::Bad("b isn't a number".into()))?;
        check_b(b)?;
        let ranges = match range_lines(&text)? {
            parsed if parsed == ranges(b) => parsed,
            _ => return Err(Error::Bad(format!("{KEY_FILE}'s range lines aren't the three ranges b = {b} gives"))),
        };
        if text.lines().count() != if ranges.is_some() { 8 } else { 5 } {
            return Err(Error::Bad(format!("{KEY_FILE} has a line this host doesn't know")));
        }
        let bytes40 = |name: &str| -> Result<[u8; 40], Error> {
            unhex(field(&text, name)?)
                .filter(|v| v.len() == 40)
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| Error::Bad(format!("{name} isn't 40 bytes of hex")))
        };
        let as_node = |bytes: &[u8]| bytes.try_into().map_err(|_| Error::Bad("pubkey isn't 40 bytes of hex".into()));
        let bytes = bytes40("pubkey")?;
        let (p, root) = bytes.split_at(N);
        let pubkey = PublicKey { p: as_node(p)?, root: as_node(root)? };
        let (first, last) = field(&text, "vrf_slots")?
            .split_once(' ')
            .and_then(|(f, l)| Some((f.parse::<u32>().ok()?, l.parse::<u32>().ok()?)))
            .ok_or_else(|| Error::Bad("vrf_slots is 'first last'".into()))?;
        let vrf_slots = first..=last;
        // key.txt is outside data: a last slot below the first is refused, not subtracted.
        let slots = u64::from(last).checked_sub(u64::from(first)).ok_or_else(|| Error::Bad("vrf_slots' last is below its first".into()))?;
        let batches = (slots + 1) / BATCH;
        let (tree, top, vrf) = (File::open(dir.join(TREE_FILE))?, File::open(dir.join(TOP_FILE))?, File::open(dir.join(VRF_FILE))?);
        sized(&tree, (2usize << b) * N - N, TREE_FILE)?;
        sized(&top, (H - usize::from(b)) * N, TOP_FILE)?;
        sized(&vrf, batches as usize * UPPER_BYTES, VRF_FILE)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            name: field(&text, "name")?.to_string(),
            b,
            pubkey,
            vrf_root: bytes40("vrf_root")?,
            vrf_slots,
            ranges,
            tree,
            top,
            vrf,
        })
    }

    pub fn b(&self) -> u8 {
        self.b
    }

    /// The three leaf ranges of the key, `None` for the tests' `b = 10`.
    pub fn ranges(&self) -> Option<[LeafRange; 3]> {
        self.ranges
    }

    /// Range `which` (1, 2 or 3) of the key.
    pub fn range(&self, which: u8) -> Result<LeafRange, Error> {
        let ranges = self.ranges.ok_or_else(|| Error::Bad(format!("a tree of b = {} has no leaf ranges: it is the tests'", self.b)))?;
        let index = usize::from(which.checked_sub(1).ok_or_else(|| Error::Bad("the range is 1, 2 or 3".into()))?);
        ranges.get(index).copied().ok_or_else(|| Error::Bad(format!("the range is 1, 2 or 3, not {which}")))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn pubkey(&self) -> &PublicKey {
        &self.pubkey
    }

    pub fn vrf_root(&self) -> &VrfValue {
        &self.vrf_root
    }

    pub fn vrf_slots(&self) -> &RangeInclusive<u32> {
        &self.vrf_slots
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The leaf hash of `e` and its 32 siblings, levels 0 to 31. Refuses `e >= 2^b`, and a path that doesn't climb
    /// to the public key's root: a `tree.bin` that isn't the key's must never reach the board.
    pub fn path(&self, e: u32) -> Result<(Node, [Node; H]), Error> {
        let b = usize::from(self.b);
        if u64::from(e) >= 1u64 << b {
            return Err(Error::Bad(format!("leaf {e} is outside the tree of b = {}", self.b)));
        }
        let mut path = [[0u8; N]; H];
        for (level, out) in path.iter_mut().enumerate() {
            let sibling = (e as usize >> level) ^ 1;
            *out = if level < b {
                read_node(&self.tree, node_index(b, level, sibling) as usize)?
            } else {
                read_node(&self.top, level - b)?
            };
        }
        let leaf = read_node(&self.tree, e as usize)?;
        let p = &self.pubkey.p;
        let root = keccak256::path_fold(leaf, e as usize, &path, |z, j, children| node(p, z, j as u32, children));
        if root != self.pubkey.root {
            return Err(Error::Bad(format!("the path of leaf {e} doesn't climb to the key's root: {TREE_FILE} or {TOP_FILE} isn't the key's")));
        }
        Ok((leaf, path))
    }

    /// The 22 upper siblings of `slot`'s secret batch, bytes 272..1152 of the block body (§8).
    pub fn upper(&self, slot: u32) -> Result<[VrfValue; UPPER], Error> {
        if !self.vrf_slots.contains(&slot) {
            return Err(Error::Bad(format!("slot {slot} is outside the key's VRF range {}..={}", self.vrf_slots.start(), self.vrf_slots.end())));
        }
        let batch = (u64::from(slot) - u64::from(*self.vrf_slots.start())) / BATCH;
        let mut bytes = [0u8; UPPER_BYTES];
        self.vrf.read_exact_at(&mut bytes, batch * UPPER_BYTES as u64)?;
        let mut out = [[0u8; 40]; UPPER];
        for (value, bytes) in out.iter_mut().zip(bytes.chunks_exact(40)) {
            value.copy_from_slice(bytes);
        }
        Ok(out)
    }

    /// The board's import act for this key (§5.2) as the copy that holds range `which` (1, 2 or 3): the act
    /// carries the range, and its path is the range's `lo` leaf's, so the board can check the seed against it.
    /// `ceiling`: the highest epoch the key may sign for until the next `extend`; `None`: the copy sleeps, with no
    /// ceiling, until `recover` (§5.3). `fee`: the key's first fee recipient and the time of the order that last set it
    /// (§7.1); `None`: the key signs no proposer preference until `set-fee`.
    pub fn import_act(&self, key: KeyId, which: u8, ceiling: Option<u64>, fee: Option<Fee>) -> Result<Act, Error> {
        let range = self.range(which)?;
        Ok(Act::ImportTestKey {
            key,
            b: self.b,
            range,
            pubkey: self.pubkey,
            vrf_root: self.vrf_root,
            seed: seed(&self.name, self.b),
            vrf_seed: vrf_seed(&self.name),
            network: test_network(),
            path: self.path(range.lo)?.1,
            ceiling: ceiling.unwrap_or(0),
            fee,
            cold: ceiling.is_none(),
        })
    }
}
