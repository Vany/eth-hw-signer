//! A small fake board that speaks the wire over an in-memory `Port`: one shared queue of reply bytes per board.
//! It is a fake for the client, not a model of the board's rules.
//!
//! Every test file compiles this module on its own, and not each one uses every helper.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::io;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use lean_vrf::VrfKey;
use lean_xmss::internals;
use lean_xmss::LeanXmssExpandedSecretKey;
use solo_api::records::{ForkEntry, Schedule};
use solo_api::seams::Duties;
use solo_api::wire::{Act, Admin, Begin, Begun, Fee, Finish, KeyEntry, Keys, Writer, BEGUN, SIGNED, WORKING};
use solo_api::{Message, Node, Refusal, SIG_LEN};
use solo_duty::IzarDuties;
use solo_host::link::Port;
use solo_host::search::randomizer_plus;
use solo_host::testkey::{self, Tree};

pub type Shared = Arc<(Mutex<Board>, Condvar)>;

/// A fresh directory for one test, removed by the caller at its end.
pub fn scratch(tag: &str) -> std::path::PathBuf {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("solo-host-{tag}-{}-{n}", std::process::id()))
}

/// The lines every image prints; the fake lacks everything the test image lacks.
pub fn info_text() -> String {
    "board_id=0000000000000000000000000000000000000000000000000000000000000000\n\
     board_state=ready\nfreeze=-\ncounter=3\n\
     serial=0123456789ABCDEF01234567\nbuild=fake\n\
     missing=proof_of_possession,Receipt,subtree_rebuild,handover\n"
        .into()
}

pub fn lock(board: &Shared) -> MutexGuard<'_, Board> {
    board.0.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the board does with one request.
#[derive(Clone, Debug, PartialEq)]
pub enum Answer {
    Refuse(Refusal),
    /// Bytes sent in place of a frame.
    Raw(Vec<u8>),
    /// The same, then the port is gone.
    Gone(Vec<u8>),
    /// `BEGIN`: an open entry at `leaf` (the board's next_leaf if `None`), with this R0 and M where given.
    Begun { leaf: Option<u32>, r0: Option<Node>, m: Option<Message> },
    /// `FINISH`: a correct signature, but at another leaf.
    SignAt(u32),
    /// `FINISH`: the board's own signature with one bit flipped.
    Corrupt,
    /// `FINISH`: a second, valid signature for the last finished leaf, with the next counter.
    NextCounter,
    /// The board's own logic, where a script would otherwise say otherwise.
    Default,
}

/// A key the fake holds: `next_leaf` starts at 0, whatever `b` says.
pub struct Keyed {
    pub tree: Tree,
    pub seed: [u8; 32],
    pub vrf: VrfKey,
    pub next_leaf: u32,
    /// The copy's leaf range, whatever the test gives it at b = 10.
    pub range: solo_api::records::LeafRange,
    pub open: Option<Entry>,
    /// The last finished entry: `(e, M, R0, c)`.
    pub last: Option<(u32, Message, Node, u32)>,
    pub cache: Vec<(u8, Vec<u8>, [u8; SIG_LEN])>,
    pub tokens: u32,
    pub marks: solo_api::records::Marks,
    /// The key's fee recipient as `KEY_STATUS` shows it.
    pub fee: Option<Fee>,
    /// The switch that makes the fake keep the old one when it takes a `SetFee` or a `Recover`.
    pub keep_fee: bool,
    /// As `KEY_STATUS` shows them: 0 active, 1 cold.
    pub phase: u8,
    pub s_in: u64,
    pub occasional: [u32; 4],
    pub occasional_len: u8,
    /// RAM: the PoP job, gone at RESET.
    pub pop: Option<(u32, Message, Option<[u8; SIG_LEN]>)>,
    /// The first `POP` of a search has answered `WORKING`.
    pub pop_asked: bool,
    /// After the first `WORKING`, drop the job: a restart in mid-search.
    pub pop_drop_after_working: bool,
}

pub struct Entry {
    pub e: u32,
    pub r0: Node,
    pub m: Message,
    pub kind: u8,
    pub body: Vec<u8>,
}

pub struct Board {
    pub info: String,
    /// One answer per `(cmd, ordinal)`, used once.
    pub script: Vec<(u8, usize, Answer)>,
    pub counts: [usize; 10],
    pub input: Vec<u8>,
    pub queue: VecDeque<u8>,
    /// Replies held back until `release`.
    pub held: VecDeque<u8>,
    pub hold: bool,
    pub gone: bool,
    pub keyed: Option<Keyed>,
    /// The last `ADMIN` payload, as sent.
    pub last_admin: Option<Vec<u8>>,
    /// Every `BEGIN`'s kind and body in order, refused or not.
    pub begins: Vec<(u8, Vec<u8>)>,
    /// What `KEYS` answers: the fork entries, and the tombstones in the board record's order.
    pub forks: Vec<ForkEntry>,
    pub tombs: Vec<KeyEntry>,
}

pub fn board(info: &str) -> Shared {
    Arc::new((
        Mutex::new(Board {
            info: info.into(),            script: Vec::new(),
            counts: [0; 10],
            input: Vec::new(),
            queue: VecDeque::new(),
            held: VecDeque::new(),
            hold: false,
            gone: false,
            keyed: None,
            last_admin: None,
            begins: Vec::new(),
            forks: Vec::new(),
            tombs: Vec::new(),
        }),
        Condvar::new(),
    ))
}

/// The board holds the test key in `dir`: it can answer `KEY_STATUS`, `BEGIN` and `FINISH`.
pub fn keyed(board: &Shared, dir: &Path) {
    let tree = Tree::open(dir).expect("a key directory");
    let vrf = VrfKey::pruned(testkey::vrf_seed(tree.name()), tree.vrf_slots().clone()).expect("a range");
    lock(board).keyed = Some(Keyed {
        seed: testkey::seed(tree.name(), tree.b()),
        tree,
        vrf,
        next_leaf: 0,
        range: solo_api::records::LeafRange { lo: 0, hi: 1 << 10 },
        open: None,
        last: None,
        cache: Vec::new(),
        tokens: 100,
        marks: solo_api::records::Marks::default(),
        fee: Some(Fee { address: [0x11; 20], at: 5 }),
        keep_fee: false,
        phase: 0,
        s_in: 5,
        occasional: [0; 4],
        occasional_len: 0,
        pop: None,
        pop_asked: false,
        pop_drop_after_working: false,
    });
}

pub fn refuse(r: Refusal) -> Vec<u8> {
    vec![r as u8, 0, 0]
}

pub fn frame(status: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![status, (payload.len() >> 8) as u8, payload.len() as u8];
    out.extend_from_slice(payload);
    out
}

impl Board {
    pub fn scripted(&mut self, cmd: u8, ordinal: usize, answer: Answer) {
        self.script.push((cmd, ordinal, answer));
    }

    /// Forgets every scripted answer for the `ordinal`-th request of `cmd`.
    pub fn unscript(&mut self, cmd: u8, ordinal: usize) {
        self.script.retain(|&(c, o, _)| !(c == cmd && o == ordinal));
    }

    /// The `ordinal`-th request of `cmd`, in order of arrival.
    pub fn handle(&mut self, frame: &[u8]) -> Vec<u8> {
        let (cmd, payload) = (frame[0], &frame[3..]);
        let Some(count) = self.counts.get_mut(usize::from(cmd)) else {
            return refuse(Refusal::BadRequest);
        };
        let ordinal = *count;
        *count += 1;
        if cmd == solo_api::wire::BEGIN {
            self.begins.extend(Begin::read(payload).map(|b| (b.kind, b.body.to_vec())));
        }
        let at = self.script.iter().position(|&(c, o, _)| c == cmd && o == ordinal);
        let scripted = at.map(|at| self.script.remove(at).2);
        match scripted {
            Some(Answer::Refuse(r)) => return refuse(r),
            Some(Answer::Raw(bytes)) => return bytes,
            Some(Answer::Gone(bytes)) => {
                self.gone = true;
                return bytes;
            }
            Some(Answer::Default) | None => {}
            Some(other) => return self.scripted_answer(cmd, payload, other),
        }
        self.answer(cmd, payload)
    }

    fn scripted_answer(&mut self, cmd: u8, payload: &[u8], answer: Answer) -> Vec<u8> {
        match (cmd, answer) {
            (solo_api::wire::BEGIN, Answer::Begun { leaf, r0, m }) => {
                let Some(k) = &self.keyed else { return refuse(Refusal::BadRequest) };
                let Some(begin) = Begin::read(payload) else { return refuse(Refusal::BadRequest) };
                let (made_r0, made_m) = made_up(begin.kind, begin.body);
                let (r0, m) = (r0.unwrap_or(made_r0), m.unwrap_or(made_m));
                let mut buf = [0u8; 64];
                let mut w = Writer::new(&mut buf);
                Begun { e: leaf.unwrap_or(k.next_leaf), r0, m }.write(&mut w).expect("fits");
                let n = w.len;
                frame(0, &[&[BEGUN], &buf[..n]].concat())
            }
            (solo_api::wire::FINISH, Answer::SignAt(e)) => {
                let Some(k) = &mut self.keyed else { return refuse(Refusal::BadRequest) };
                let Some(f) = Finish::read(payload) else { return refuse(Refusal::BadRequest) };
                let sig = k.open.as_ref().and_then(|entry| {
                    let ground = solo_host::search::find(k.tree.pubkey(), e, &entry.m, &entry.r0, f.c.saturating_add(1));
                    ground.and_then(|c| k.signature(e, &entry.m, &entry.r0, c))
                });
                match sig {
                    Some(sig) => k.close(sig, f.c),
                    None => refuse(Refusal::BadCounter),
                }
            }
            (solo_api::wire::FINISH, Answer::Corrupt) => {
                let mut reply = self.answer(cmd, payload);
                reply[1 + 700] ^= 1;
                reply
            }
            (solo_api::wire::FINISH, Answer::NextCounter) => {
                let Some(k) = &self.keyed else { return refuse(Refusal::BadRequest) };
                let Some((e, m, r0, c)) = &k.last else { return refuse(Refusal::NoOpenEntry) };
                let next = solo_host::search::find(k.tree.pubkey(), *e, m, r0, c.saturating_add(1));
                match next.and_then(|next| k.signature(*e, m, r0, next)) {
                    Some(sig) => k.signed(sig, solo_api::seams::DutyKind::Attestation as u8, &[0; 128]),
                    None => refuse(Refusal::BadCounter),
                }
            }
            _ => self.answer(cmd, payload),
        }
    }

    /// The board's own logic, without a script.
    fn answer(&mut self, cmd: u8, payload: &[u8]) -> Vec<u8> {
        match cmd {
            solo_api::wire::INFO => frame(0, self.info.as_bytes()),
            solo_api::wire::KEY_STATUS => self.keyed.as_ref().map(|k| frame(0, &k.status())).unwrap_or_else(|| refuse(Refusal::UnknownKey)),
            solo_api::wire::KEYS => self.keys().map(|payload| frame(0, &payload)).unwrap_or_else(|r| refuse(r)),
            solo_api::wire::BEGIN => self.begin(payload),
            solo_api::wire::FINISH => self.finish(payload),
            solo_api::wire::NONCE => frame(0, &[0x42; 32]),
            solo_api::wire::ADMIN => {
                self.last_admin = Some(payload.to_vec());
                if let Some(admin) = Admin::read(payload) {
                    let paid = match admin.act {
                        // A `SetFee` sets the key's fee recipient, unless the test says to keep the old one; a `Recover` with one alike.
                        Act::SetFee { address, .. } => Some((address, admin.signed_at)),
                        Act::Recover { c_max, fee, .. } => {
                            let k = self.keyed.as_mut().expect("a key");
                            (k.phase, k.s_in) = (0, k.s_in + 1);
                            k.marks.att_source_min = k.marks.att_source_min.max(c_max + 1);
                            k.marks.att_target_next = k.marks.att_target_next.max(c_max + 2);
                            fee.map(|fee| (fee.address, admin.signed_at))
                        }
                        Act::Raise { epoch, .. } => {
                            let k = self.keyed.as_mut().expect("a key");
                            k.marks.att_source_min = k.marks.att_source_min.max(epoch);
                            k.marks.att_target_next = k.marks.att_target_next.max(epoch + 1);
                            None
                        }
                        Act::Release { pubkey_hash, .. } => {
                            self.tombs.iter_mut().filter(|t| t.pubkey_hash == pubkey_hash).for_each(|t| (t.slot, t.phase) = (None, None));
                            if let Some(k) = &mut self.keyed {
                                k.pop = None;
                                k.pop_asked = false;
                            }
                            None
                        }
                        Act::Pop { chain_id, bls, leaf, path, .. } => {
                            if let Some(err) = self.take_pop(chain_id, bls, leaf, path) {
                                return err;
                            }
                            None
                        }
                        _ => None,
                    };
                    if let Some((address, at)) = paid {
                        let k = self.keyed.as_mut().expect("a key");
                        if !k.keep_fee {
                            k.fee = Some(Fee { address, at });
                        }
                    }
                }
                vec![0, 0, 0]
            }
            solo_api::wire::POP => self.pop_cmd(payload),
            solo_api::wire::RESET => {
                if let Some(k) = &mut self.keyed {
                    k.pop = None;
                    k.pop_asked = false;
                }
                vec![0, 0, 0]
            }
            _ => refuse(Refusal::BadRequest),
        }
    }

    /// `KEYS`: the fork entries with the hash of them as the signer computes it, then the tombstones; a board with
    /// no entry has no record to show.
    pub fn keys(&self) -> Result<Vec<u8>, Refusal> {
        if self.forks.is_empty() {
            return Err(Refusal::BoardFrozen);
        }
        let mut buf = [0u8; solo_api::wire::MAX_REPLY];
        let mut w = Writer::new(&mut buf);
        let mut schedule = Schedule { entries: [None; solo_api::MAX_FORKS] };
        for (slot, entry) in schedule.entries.iter_mut().zip(&self.forks) {
            *slot = Some(*entry);
        }
        let mut bytes = Vec::new();
        self.forks.iter().for_each(|e| {
            let mut written = [0u8; solo_api::wire::FORK_LEN];
            let len = {
                let mut inner = Writer::new(&mut written);
                solo_api::wire::write_fork(e, &mut inner);
                inner.len
            };
            bytes.extend_from_slice(&written[..len]);
        });
        let mut hash = [0u8; 32];
        keccak256::shake256(&[&bytes], &mut hash);
        Keys::write_head(hash, &schedule, &mut w).expect("fits");
        self.tombs.iter().for_each(|t| {
            t.write(&mut w).expect("fits");
        });
        let n = w.len;
        Ok(buf[..n].to_vec())
    }

    fn take_pop(&mut self, chain_id: u64, bls: [u8; 48], leaf: Node, path: [Node; 32]) -> Option<Vec<u8>> {
        let k = self.keyed.as_mut()?;
        let m = IzarDuties.pop_message(chain_id, &bls, k.tree.pubkey());
        if k.pop.as_ref().is_some_and(|(_, old, _)| *old == m) {
            return None;
        }
        let history = &k.occasional[..usize::from(k.occasional_len)];
        let Some(e) = IzarDuties.occasional_leaf(&m, history) else { return Some(refuse(Refusal::LeavesUsedUp)) };
        if k.occasional_len >= 4 {
            return Some(refuse(Refusal::LeavesUsedUp));
        }
        match k.tree.path(e) {
            Ok((want, want_path)) if want == leaf && want_path == path => {}
            Ok(_) => return Some(refuse(Refusal::WrongPath)),
            Err(_) => return Some(refuse(Refusal::LeavesUsedUp)),
        }
        let n = usize::from(k.occasional_len);
        k.occasional[n] = e;
        k.occasional_len += 1;
        k.pop = Some((e, m, None));
        k.pop_asked = false;
        None
    }

    fn pop_cmd(&mut self, payload: &[u8]) -> Vec<u8> {
        if payload.len() != 1 {
            return refuse(Refusal::BadRequest);
        }
        let Some(k) = &mut self.keyed else { return refuse(Refusal::UnknownKey) };
        let Some((e, m, sig)) = k.pop else { return refuse(Refusal::NoOpenEntry) };
        if let Some(sig) = sig {
            return frame(0, &[&[SIGNED], &sig[..]].concat());
        }
        if !k.pop_asked {
            k.pop_asked = true;
            let mut working = vec![WORKING];
            working.extend_from_slice(&e.to_be_bytes());
            working.extend_from_slice(&m);
            if k.pop_drop_after_working {
                k.pop = None;
                k.pop_asked = false;
            }
            return frame(0, &working);
        }
        let sk = LeanXmssExpandedSecretKey::pruned(&k.seed, u32::from(k.tree.b())).expect("the test key");
        let signature = lean_xmss::sign(&sk, &m, e);
        let bytes = signature.to_bytes();
        k.pop = Some((e, m, Some(bytes)));
        frame(0, &[&[SIGNED], &bytes[..]].concat())
    }

    fn begin(&mut self, payload: &[u8]) -> Vec<u8> {
        let Some(k) = &mut self.keyed else { return refuse(Refusal::BadRequest) };
        let Some(begin) = Begin::read(payload) else { return refuse(Refusal::BadRequest) };
        if let Some((_, _, sig)) = k.cache.iter().find(|(kind, body, _)| *kind == begin.kind && body == begin.body) {
            return k.signed(*sig, begin.kind, begin.body);
        }
        match k.tree.path(k.next_leaf) {
            Ok((leaf, _)) if leaf == begin.leaf => {}
            Ok(_) => return refuse(Refusal::WrongPath),
            Err(_) => return refuse(Refusal::LeavesUsedUp),
        }
        let (r0, m) = made_up(begin.kind, begin.body);
        let entry = match &k.open {
            Some(entry) if entry.kind == begin.kind && entry.body == begin.body => entry,
            Some(_) => return refuse(Refusal::Busy),
            None => k.insert(Entry { e: k.next_leaf, r0, m, kind: begin.kind, body: begin.body.to_vec() }),
        };
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        Begun { e: entry.e, r0: entry.r0, m: entry.m }.write(&mut w).expect("fits");
        let n = w.len;
        frame(0, &[&[BEGUN], &buf[..n]].concat())
    }

    fn finish(&mut self, payload: &[u8]) -> Vec<u8> {
        let Some(k) = &mut self.keyed else { return refuse(Refusal::BadRequest) };
        let Some(f) = Finish::read(payload) else { return refuse(Refusal::BadRequest) };
        let Some(entry) = &k.open else { return refuse(Refusal::NoOpenEntry) };
        if entry.e != f.e {
            return refuse(Refusal::NoOpenEntry);
        }
        if entry.m != f.m {
            return refuse(Refusal::WrongMessage);
        }
        if f.c >= solo_api::Q {
            return refuse(Refusal::CounterTooBig);
        }
        let Some(sig) = k.signature(entry.e, &entry.m, &entry.r0, f.c) else { return refuse(Refusal::BadCounter) };
        k.close(sig, f.c)
    }
}

/// The fake's R0 and M for a duty, made up from the body; M is padded as the design's message is.
pub fn made_up(kind: u8, body: &[u8]) -> (Node, Message) {
    let mut r0 = [0u8; 20];
    r0.copy_from_slice(&keccak256::hash(&[&[kind], body].concat())[..20]);
    let mut m = [0u8; 40];
    keccak256::shake256(&[b"solo TEST fake message", &[kind], body], &mut m);
    m[32..].fill(0);
    (r0, m)
}

impl Keyed {
    /// `KEY_STATUS`: 178 bytes.
    pub fn status(&self) -> Vec<u8> {
        let mut buf = [0u8; 178];
        let mut w = Writer::new(&mut buf);
        let status = solo_api::wire::KeyStatus {            next_leaf: self.next_leaf,
            open: self.open.as_ref().map(|e| e.e),
            tokens: self.tokens,
            anomalies: 0,
            cap_refusals: 0,
            phase: self.phase,
            board: 1,
            marks: self.marks,
            pubkey: *self.tree.pubkey(),
            b: self.tree.b(),
            range: self.range,
            ceiling: 1_000_000,
            s_in: self.s_in,
            fee: self.fee,
            occasional: self.occasional,
            occasional_len: self.occasional_len,
        };
        status.write(&mut w).expect("fits");
        let n = w.len;
        buf[..n].to_vec()
    }

    /// Opens the chains with upstream's public functions, as the board would from its seed.
    pub fn signature(&self, e: u32, m: &Message, r0: &Node, c: u32) -> Option<[u8; SIG_LEN]> {
        let pk = self.tree.pubkey();
        let r = randomizer_plus(r0, c);
        let x = internals::codeword(&internals::message_digest(&r, &pk.p, &pk.root, e, m))?;
        let mut starts = [0u8; 80 * 20];
        keccak256::shake256(&[&pk.p, &internals::adrs(internals::ADRS_WOTS_PRF, e, 0, 0), &self.seed], &mut starts);
        let values: [[u8; 20]; 80] = core::array::from_fn(|i| {
            let mut start = [0u8; 20];
            start.copy_from_slice(&starts[20 * i..][..20]);
            internals::chain(&pk.p, e, i, 0, usize::from(x[i]), start)
        });
        let leaf = internals::wots_pk(&pk.p, e, &values);
        let path = self.tree.path(e).ok()?.1;
        let mut sig = [0u8; SIG_LEN];
        sig[..4].copy_from_slice(&e.to_be_bytes());
        sig[4..24].copy_from_slice(&r);
        sig[24..24 + 1600].copy_from_slice(values.as_flattened());
        sig[24 + 1600..].copy_from_slice(path.as_flattened());
        let _ = leaf;
        Some(sig)
    }

    /// A `SIGNED` success payload; a block's carries the reveal of its slot.
    pub fn signed(&self, sig: [u8; SIG_LEN], kind: u8, body: &[u8]) -> Vec<u8> {
        let mut payload = vec![SIGNED];
        payload.extend_from_slice(&sig);
        let slot = body.get(..8).and_then(|b| <[u8; 8]>::try_from(b).ok()).map(u64::from_le_bytes);
        let proof = slot.and_then(|s| u32::try_from(s).ok()).and_then(|s| self.vrf.proof(s));
        if kind == solo_api::seams::DutyKind::Block as u8 {
            if let Some(proof) = proof {
                payload.extend(proof.iter().flatten());
            }
        }
        frame(0, &payload)
    }

    fn insert(&mut self, entry: Entry) -> &Entry {
        self.open = Some(entry);
        self.open.as_ref().expect("just inserted")
    }

    /// The open entry is finished: the leaf is used, the signature kept for the same request.
    fn close(&mut self, sig: [u8; SIG_LEN], c: u32) -> Vec<u8> {
        let entry = self.open.take().expect("an open entry");
        self.next_leaf = entry.e + 1;
        self.last = Some((entry.e, entry.m, entry.r0, c));
        self.cache.push((entry.kind, entry.body.clone(), sig));
        self.signed(sig, entry.kind, &entry.body)
    }
}

#[derive(Clone)]
pub struct FakePort {
    pub shared: Shared,
}

impl FakePort {
    pub fn new(shared: Shared) -> Self {
        Self { shared }
    }
}

impl Port for FakePort {
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut board = lock(&self.shared);
        if board.gone {
            return Err(io::Error::other("the port is gone"));
        }
        board.input.extend_from_slice(bytes);
        while board.input.len() >= 3 {
            let len = u16::from_be_bytes([board.input[1], board.input[2]]) as usize;
            if board.input.len() < 3 + len {
                break;
            }
            let frame: Vec<u8> = board.input.drain(..3 + len).collect();
            let reply = board.handle(&frame);
            let out = if board.hold { &mut board.held } else { &mut board.queue };
            out.extend(reply);
        }
        self.shared.1.notify_all();
        Ok(())
    }

    fn read(&mut self, buf: &mut [u8], within: Duration) -> io::Result<usize> {
        let mut board = lock(&self.shared);
        let deadline = Instant::now() + within;
        loop {
            if !board.queue.is_empty() {
                let n = buf.len().min(board.queue.len());
                for (out, byte) in buf.iter_mut().zip(board.queue.drain(..n)) {
                    *out = byte;
                }
                return Ok(n);
            }
            if board.gone {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "the port is gone"));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(0);
            }
            board = self.shared.1.wait_timeout(board, left).unwrap_or_else(|e| e.into_inner()).0;        }
    }
}

/// The command, over a port that doesn't exist: its stderr. It got as far as the port, or stopped before.
pub fn said(args: &str) -> String {
    let words = args.split(' ').filter(|w| !w.is_empty());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_solo-host")).args(["--port", "/nonexistent/port"]).args(words).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{args}");
    String::from_utf8(out.stderr).unwrap()
}

/// `good` gets as far as the port; with `wrong` added it stops before.
pub fn stops_before_the_board(good: &str, wrong: &str) {
    let text = said(good);
    assert!(text.contains("/nonexistent/port"), "{good}: {text}");
    let text = said(&format!("{good} {wrong}"));
    assert!(text.contains(&format!("unknown argument {wrong}")), "{good} {wrong}: {text}");
}

/// Held in `sign.rs` and `pop.rs` by every test that opens a transcript more than once or starts a process: between fork and
/// exec that child has a copy of every open file, also of a lock another test has just dropped.
static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    ONE.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Runs this test again as a process whose files can't grow past 1 KiB: a write past that stops partway.
pub fn in_a_full_disk(test: &str, dir: &std::path::Path) {
    let run = "trap '' XFSZ; ulimit -f 1; exec \"$0\" --exact \"$1\" --nocapture";
    let out = std::process::Command::new("bash").args(["-c", run]).arg(std::env::current_exe().unwrap()).arg(test).env("FULL_DISK", dir).output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && text.contains("1 passed"), "{text}");
}
