//! One key's state in RAM and the two calls that make a signature.
//!
//! A record is 464 bytes: `e` (4), `M` (40), `R0` (20), the
//! state (1), `c` (4) and a sequence number (4), all big endian, then zero padding. The state is 1 after commit #1 (the
//! leaf is taken, no R0), 2 after commit #2 (R0 is in the record) and 3 with commit #3 (`c` is the entry's for good).
use crate::xmss::{
    chain, digest, digest_streamed, first_randomizer, first_randomizer_streamed, key_values, tree_fold, wots_pk,
    wipe, wots_secrets,
};
use crate::*;
use lean_xmss::internals::{codeword, digest_input, digits, CHAIN_LEN, V};

/// The last leaf of the key.
const LAST_LEAF: u32 = (1 << B) - 1;

/// Where a begin stands; the record's state byte is its number.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Stage {
    /// Commit #1 went through: the leaf is taken, nothing was released.
    Taken = 1,
    /// Commit #2 went through: R0 is in the record and was returned.
    Ready = 2,
    /// Commit #3 was attempted: `c` is the entry's for good, whatever became of the commit.
    Sealed = 3,
}

// Where each field of a record starts.
const E_AT: usize = 0;
const M_AT: usize = E_AT + 4;
const R0_AT: usize = M_AT + MESSAGE_LEN;
const STAGE_AT: usize = R0_AT + 20;
const C_AT: usize = STAGE_AT + 1;
const SEQ_AT: usize = C_AT + 4;
/// Where the zero padding starts.
const PAD_AT: usize = SEQ_AT + 4;
const _: () = assert!(PAD_AT <= RECORD_LEN);

/// The `L` bytes of `bytes` that start at `at`.
fn take<const L: usize>(bytes: &[u8], at: usize) -> [u8; L] {
    core::array::from_fn(|k| bytes[at + k])
}

/// The record of a commit: [`RECORD_LEN`] bytes, zero where no field sits.
fn record(seq: u32, e: u32, m: &Message, r0: &Node, stage: Stage, c: u32) -> [u8; RECORD_LEN] {
    let mut out = [0; RECORD_LEN];
    out[E_AT..M_AT].copy_from_slice(&e.to_be_bytes());
    out[M_AT..R0_AT].copy_from_slice(m);
    out[R0_AT..STAGE_AT].copy_from_slice(r0);
    out[STAGE_AT] = stage as u8;
    out[C_AT..SEQ_AT].copy_from_slice(&c.to_be_bytes());
    out[SEQ_AT..PAD_AT].copy_from_slice(&seq.to_be_bytes());
    out
}

/// What a record read back says: `e`, `M`, `R0` and `c`.
fn fields(read_back: &[u8; RECORD_LEN]) -> (u32, Message, Node, u32) {
    (
        u32::from_be_bytes(take(read_back, E_AT)),
        take(read_back, M_AT),
        take(read_back, R0_AT),
        u32::from_be_bytes(take(read_back, C_AT)),
    )
}

/// leanVM's `wots::randomizer_plus` (private there), nearly line for line; see THIRD-PARTY.md: `base + c` modulo `2^160`, both big endian.
fn randomizer_plus(base: &Node, c: u32) -> Node {
    let (high, low) = base.split_first_chunk::<4>().unwrap();
    let (low, carry) = u128::from_be_bytes(*low.as_array().unwrap()).overflowing_add(u128::from(c));
    let high = u32::from_be_bytes(*high).wrapping_add(u32::from(carry));
    let mut out = [0; 20];
    out[..4].copy_from_slice(&high.to_be_bytes());
    out[4..].copy_from_slice(&low.to_be_bytes());
    out
}

/// One key's state in RAM: the next leaf, the begin in flight, and the key's values.
pub struct Signer {
    next_leaf: u32,
    entry: Option<Entry>,
    /// Counts the commits since the start; the first is 1.
    seq: u32,
    /// `SK.prf`, from the seed at [`Signer::new`].
    sk_prf: [u8; 32],
    /// `P` and the root, the compiled public key; finish checks `P` against the seed's.
    p: Node,
    root: Node,
}

/// A begin in flight. A new begin replaces it: a leaf the host abandons is burnt, never signed twice.
#[derive(Clone, Copy)]
struct Entry {
    e: u32,
    m: Message,
    /// Zero until commit #2.
    r0: Node,
    leaf_hash: Node,
    path: [Node; 32],
    stage: Stage,
}

impl Signer {
    /// The state after a start: the next leaf is [`FIRST_LEAF`], no entry open.
    pub fn new() -> Self {
        let (mut p, mut sk_prf) = ([0; 20], [0; 32]);
        key_values(&SEED, &(0..=LAST_LEAF), &mut p, &mut sk_prf);
        let signer = Self {
            next_leaf: FIRST_LEAF,
            entry: None,
            seq: 0,
            sk_prf,
            p: PUBLIC_KEY[..20].try_into().unwrap(),
            root: PUBLIC_KEY[20..].try_into().unwrap(),
        };
        wipe(&mut sk_prf);
        signer
    }

    pub fn next_leaf(&self) -> u32 {
        self.next_leaf
    }

    /// Writes one record and reads it back: `Err(CommitFailed)` unless the store returns exactly the record.
    fn commit(
        &mut self,
        p: &mut impl Platform,
        e: u32,
        m: &Message,
        r0: &Node,
        stage: Stage,
        c: u32,
    ) -> Result<[u8; RECORD_LEN], Refusal> {
        self.seq = self.seq.wrapping_add(1);
        let record = record(self.seq, e, m, r0, stage, c);
        match p.commit(&record) {
            Some(read_back) if read_back == record => Ok(read_back),
            _ => Err(Refusal::CommitFailed),
        }
    }

    /// Takes leaf `e` for message `m` and returns the first randomizer R0. `e` must be the next leaf and inside the
    /// key's leaves, and `leaf_hash` with `path` must reach the root; a refusal before commit #1 changes nothing. A
    /// failed commit leaves the leaf taken and unfinishable.
    pub fn begin(
        &mut self,
        p: &mut impl Platform,
        e: u32,
        m: &Message,
        leaf_hash: &Node,
        path: &[Node; 32],
    ) -> Result<(Node, BeginCycles), Refusal> {
        let t0 = p.cycles();
        if e != self.next_leaf || e > LAST_LEAF {
            return Err(Refusal::WrongLeaf);
        }
        if tree_fold(&self.p, e, leaf_hash, path) != self.root {
            return Err(Refusal::WrongPath);
        }
        let t1 = p.cycles();
        let mut entry = Entry {
            e,
            m: *m,
            r0: [0; 20],
            leaf_hash: *leaf_hash,
            path: *path,
            stage: Stage::Taken,
        };
        self.next_leaf += 1;
        self.entry = Some(entry);
        self.commit(p, e, m, &entry.r0, entry.stage, 0)?;
        let t2 = p.cycles();
        let r0 = first_randomizer(&self.sk_prf, &self.p, e, m);
        if r0 != first_randomizer_streamed(&self.sk_prf, &self.p, e, m) {
            return Err(Refusal::SelfCheckFailed);
        }
        let t3 = p.cycles();
        entry.r0 = r0;
        entry.stage = Stage::Ready;
        self.commit(p, e, m, &r0, Stage::Ready, 0)?;
        self.entry = Some(entry);
        let t4 = p.cycles();
        Ok((
            r0,
            BeginCycles {
                climb: t1.wrapping_sub(t0),
                commit1: t2.wrapping_sub(t1),
                r0: t3.wrapping_sub(t2),
                commit2: t4.wrapping_sub(t3),
                total: t4.wrapping_sub(t0),
            },
        ))
    }

    /// Opens the chains of leaf `e` at the codeword of `R0 + c`. `out` is written only when the signature checks;
    /// after commit #3 the entry is sealed, so it is never finished with another `c`.
    pub fn finish(
        &mut self,
        p: &mut impl Platform,
        e: u32,
        m: &Message,
        c: u32,
        out: &mut [u8; SIG_LEN],
    ) -> Result<FinishCycles, Refusal> {
        let t0 = p.cycles();
        let entry = match &self.entry {
            Some(entry) if entry.e == e && entry.stage == Stage::Ready => *entry,
            _ => return Err(Refusal::NoOpenEntry),
        };
        if *m != entry.m {
            return Err(Refusal::WrongMessage);
        }
        if c >= C_LIMIT {
            return Err(Refusal::CounterTooLarge);
        }
        // The digest of the stored e, M and R0.
        let x = codeword(&digest(&digest_input(
            &randomizer_plus(&entry.r0, c),
            &self.p,
            &self.root,
            entry.e,
            &entry.m,
        )))
        .ok_or(Refusal::NotCodeword)?;
        let t1 = p.cycles();
        self.entry = Some(Entry {
            stage: Stage::Sealed,
            ..entry
        });
        let read_back = self.commit(p, entry.e, &entry.m, &entry.r0, Stage::Sealed, c)?;
        let t2 = p.cycles();
        // Again from what the store read back, and the seed's P against the compiled one.
        let (e, m, r0, c) = fields(&read_back);
        let again = digest_streamed(&digest_input(&randomizer_plus(&r0, c), &self.p, &self.root, e, &m));
        let again_ok = digits(&again) == x;
        let (mut p_again, mut sk_prf) = ([0; 20], [0; 32]);
        key_values(&SEED, &(0..=LAST_LEAF), &mut p_again, &mut sk_prf);
        wipe(&mut sk_prf);
        if !again_ok || p_again != self.p {
            return Err(Refusal::SelfCheckFailed);
        }
        let t3 = p.cycles();
        let mut starts = [[0; 20]; V];
        wots_secrets(&self.p, &SEED, e, &mut starts);
        let t4 = p.cycles();
        // Filled in place, not by `from_fn`: that keeps a second copy, which the wipe below would miss.
        let mut values = [[0; 20]; V];
        for (i, value) in values.iter_mut().enumerate() {
            *value = chain(&self.p, e, i, 0, usize::from(x[i]), starts[i]);
        }
        wipe(starts.as_flattened_mut());
        let t5 = p.cycles();
        let ends: [Node; V] = core::array::from_fn(|i| {
            chain(&self.p, e, i, usize::from(x[i]), CHAIN_LEN - 1 - usize::from(x[i]), values[i])
        });
        if wots_pk(&self.p, e, &ends) != entry.leaf_hash {
            // Not released, so secret still.
            wipe(values.as_flattened_mut());
            return Err(Refusal::SelfCheckFailed);
        }
        let t6 = p.cycles();
        // Entry used up: a second finish finds none.
        self.entry = None;
        let r = randomizer_plus(&r0, c);
        out[..4].copy_from_slice(&e.to_be_bytes());
        out[4..24].copy_from_slice(&r);
        out[24..24 + V * 20].copy_from_slice(values.as_flattened());
        out[24 + V * 20..].copy_from_slice(entry.path.as_flattened());
        Ok(FinishCycles {
            check: t1.wrapping_sub(t0),
            commit3: t2.wrapping_sub(t1),
            recheck: t3.wrapping_sub(t2),
            starts: t4.wrapping_sub(t3),
            steps: t5.wrapping_sub(t4),
            selfcheck: t6.wrapping_sub(t5),
            total: t6.wrapping_sub(t0),
        })
    }
}

impl Default for Signer {
    fn default() -> Self {
        Self::new()
    }
}
