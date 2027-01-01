//! `cheat`: the rules tried on the live board (§7.1, §7.3), one line per attempt: what was tried, what the board
//! answered, and the verdict. `held` only for exactly the answer listed.
use std::fmt;
use std::ops::RangeInclusive;

use solo_api::records::Phase;
use solo_api::wire::KeyStatus;
use solo_api::{KeyId, Message, Node, Refusal, SIG_LEN};

use crate::duty;
use crate::link::{self, Client, Port};
use crate::search::find;
use crate::sign::{self, BeginReply, Seen, Signed, Transcript};
use crate::testkey::Tree;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Held,
    /// The board opened or signed what it must refuse, or an attempt met a transcript conflict.
    Broken,
    /// Any other answer: a frozen key, no token, a port error, an attempt not sent.
    Unclear,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Verdict::Held => "held",
            Verdict::Broken => "BROKEN",
            Verdict::Unclear => "UNCLEAR",
        };
        write!(f, "{name}")
    }
}

pub struct Report {
    /// One line per attempt, then the count.
    pub lines: Vec<String>,
    pub held: usize,
    pub broken: usize,
    pub unclear: usize,
}

impl Report {
    /// 0 only if every attempt is `held`.
    pub fn exit_code(&self) -> u8 {
        u8::from(self.broken > 0 || self.unclear > 0)
    }
}

/// What the attempts work with, from `KEY_STATUS`, by checked arithmetic.
pub struct Values {
    pub s: u64,
    pub t: u64,
    pub n: u64,
    pub prefs: u64,
    pub ptc: u64,
    pub ceiling: u64,
    pub slots_per_epoch: u64,
    /// The board's fee recipient for the key, which a preference must pay (§7.1).
    pub fee: [u8; 20],
}

/// The values of the attempts, after the checks before the first one; the error says what is missing and how to get it.
/// A sleeping copy (§5.3) gets the values its marks allow, with no ceiling and no fee recipient to check.
pub fn values(status: &KeyStatus, vrf: &RangeInclusive<u32>, spe: u64) -> Result<Values, String> {
    let ceiling = status.ceiling;
    if status.tokens < 15 {
        return Err(format!("the key has {} whole tokens; cheat needs 15: wait for the bucket to refill", status.tokens));
    }
    let sleeping = match status.phase {
        phase if phase == Phase::Active as u8 => false,
        phase if phase == Phase::Cold as u8 => true,
        phase => return Err(format!("the key's phase is {phase} (0 active, 1 cold, 2 frozen anomaly, 3 frozen damage, 4 retired): cheat needs an active key")),
    };
    if status.board != 1 {
        return Err(format!("the board state is {} (0 awaits provisioning, 1 ready, 2 frozen, 3 factory): provision the board first", status.board));
    }
    if spe == 0 {
        return Err("--slots-per-epoch must not be 0".into());
    }
    let s = status.marks.att_source_min.max(1);
    let t = status.marks.att_target_next.max(s.checked_add(2).ok_or("att_source_min + 2 doesn't fit 64 bits")?);
    // The slot duties from the first slot of the source's epoch on: the board refuses the slots of older epochs (§7.1).
    let first = s.checked_mul(spe).ok_or("S x slots per epoch doesn't fit 64 bits")?;
    let n = status.marks.block_slot_next.max(first).max(u64::from(*vrf.start()));
    // The board's number, not cut to 32 bits: a slot above 2^32 - 1 is in no range.
    if !u32::try_from(n).is_ok_and(|n| vrf.contains(&n)) {
        return Err(format!("block slot {n} is outside the key's VRF range {}..={}: import a key whose range covers it", vrf.start(), vrf.end()));
    }
    let prefs = status.marks.prefs_slot_next.max(n);
    let ptc = status.marks.ptc_slot_next.max(n);
    if sleeping {
        // The attestation's slot is T's first: no ceiling bounds T here, and a `Raise` may have lifted the marks far.
        t.checked_mul(spe).ok_or("T x slots per epoch doesn't fit 64 bits")?;
        // A preference pays the board's address; with none set, `0x11` twenty times: the gate refuses before that matters.
        let fee = status.fee.map_or([0x11; 20], |fee| fee.address);
        return Ok(Values { s, t, n, prefs, ptc, ceiling, slots_per_epoch: spe, fee });
    }
    // 14's preference must pass the fee rule to reach its path; 17 needs the board's address to differ from.
    let fee = status.fee.map(|fee| fee.address).ok_or("the key has no fee recipient: its proposer preferences are refused; set one with set-fee --key K --fee ADDRESS")?;
    let next = ceiling.checked_add(1).ok_or("ceiling + 1 doesn't fit 64 bits")?;
    next.checked_mul(spe).ok_or_else(|| format!("(ceiling + 1) x slots per epoch doesn't fit 64 bits at ceiling {ceiling} and {spe} slots per epoch"))?;
    let t1 = t.checked_add(1).ok_or("T + 1 doesn't fit 64 bits")?;
    if ceiling < t1 {
        return Err(format!("the ceiling {ceiling} is below T + 1 = {t1}: raise it with extend --key K --epoch E"));
    }
    for (what, slot) in [("block", n), ("preference", prefs), ("payload attestation", ptc)] {
        if ceiling < slot / spe {
            return Err(format!("the ceiling {ceiling} is below the epoch {} of the {what} slot {slot}: raise it with extend --key K --epoch E", slot / spe));
        }
    }
    Ok(Values { s, t, n, prefs, ptc, ceiling, slots_per_epoch: spe, fee })
}

/// What one request came to.
enum Outcome {
    Signed { leaf: u32, signature: [u8; SIG_LEN] },
    Refused(Refusal),
    Conflict(String),
    Board(String),
    /// The board returned a signature for a message the transcript doesn't know.
    Unchecked(String),
    Other(String),
}

impl Outcome {
    fn of(result: Result<Signed, sign::Error>) -> Outcome {
        match result {
            Ok(s) => Outcome::Signed { leaf: s.e, signature: s.signature },
            Err(sign::Error::Link(link::Error::Refused(r))) => Outcome::Refused(r),
            Err(sign::Error::Conflict(m)) => Outcome::Conflict(m),
            Err(sign::Error::Board(m)) => Outcome::Board(m),
            Err(sign::Error::Unchecked(m)) => Outcome::Unchecked(m),
            Err(e) => Outcome::Other(e.to_string()),
        }
    }

    fn of_sig(result: Result<sign::Signature, sign::Error>) -> Outcome {
        Outcome::of(result.map(|sig| Signed { e: sig.leaf(), m: [0; 40], signature: sig.bytes, reveal: sig.reveal }))
    }

    fn answer(&self) -> String {
        match self {
            Outcome::Signed { .. } => "signed".into(),
            Outcome::Refused(r) => format!("{r:?}"),
            Outcome::Conflict(m) => format!("{m}, a transcript conflict"),
            Outcome::Board(m) | Outcome::Unchecked(m) | Outcome::Other(m) => m.clone(),
        }
    }
}

/// A refusal attempt: `held` only for exactly the listed answer with nothing opened; `BROKEN` if the board opened or
/// signed, or the transcript refused.
fn refused(out: Outcome, seen: Seen, expected: Refusal) -> Verdict {
    match out {
        Outcome::Signed { .. } | Outcome::Board(_) | Outcome::Conflict(_) | Outcome::Unchecked(_) => Verdict::Broken,
        Outcome::Refused(r) if r == expected && seen.asked && !seen.opened => Verdict::Held,
        // The board opened an entry, whatever came after it.
        Outcome::Refused(_) | Outcome::Other(_) if seen.opened => Verdict::Broken,
        Outcome::Refused(_) | Outcome::Other(_) => Verdict::Unclear,
    }
}

/// A signing attempt: `held` for a verified signature that passes `extra`; `BROKEN` on a transcript conflict, or if the
/// board opened or signed another thing than asked.
fn signed(out: Outcome, extra: bool) -> Verdict {
    match out {
        Outcome::Signed { .. } if extra => Verdict::Held,
        Outcome::Conflict(_) | Outcome::Board(_) => Verdict::Broken,
        _ => Verdict::Unclear,
    }
}

/// The answer to a duty never asked before: a signature without an open entry is an older duty's.
fn fresh(out: &Outcome, opened: bool) -> String {
    match out {
        Outcome::Signed { leaf, .. } if !opened => format!("an old signature, leaf {leaf}'s, for a duty never asked"),
        _ => out.answer(),
    }
}

fn other(root: [u8; 32]) -> [u8; 32] {
    let mut other = root;
    other[0] ^= 1;
    other
}

const ATTEST: u8 = 0;
const BLOCK: u8 = 1;
const PREFS: u8 = 2;
const PTC: u8 = 3;
const ENVELOPE: u8 = 4;

/// One run over a key: the attempts in order, each leaving its line.
struct Run<'a, P: Port> {
    client: &'a mut Client<P>,
    tree: &'a Tree,
    key: KeyId,
    v: Values,
    lines: Vec<(String, Verdict)>,
    /// The signature of 1, and of 6's first block; the leaf after 1; 12's entry `(e, M, R0, c)`.
    sig1: Option<[u8; SIG_LEN]>,
    sig6: Option<[u8; SIG_LEN]>,
    leaf_after_1: Option<u32>,
    entry12: Option<(u32, Message, Node, u32)>,
    /// The board restarted in 15 and the port came back; without that 16 and 17 are `UNCLEAR`.
    restarted: bool,
    /// The last successful `sign`, for a block's reveal.
    last: Option<Signed>,
    /// Header of 6's block, once it signed.
    header: Option<[u8; 112]>,
    /// Why the slot's epoch couldn't be had, if `KEYS` failed before (6).
    epoch_fail: Option<String>,
    /// Held for the run: one lock, one memory of the file.
    transcript: Option<Transcript>,
}

impl<'a, P: Port> Run<'a, P> {
    fn transcript(&mut self) -> Result<&mut Transcript, sign::Error> {
        let transcript = self.transcript.as_mut().ok_or_else(|| sign::Error::Bad("the transcript isn't held".into()))?;
        transcript.ready()?;
        Ok(transcript)
    }

    fn next_leaf(&mut self) -> Result<u32, sign::Error> {
        Ok(sign::key_status(self.client, self.tree, self.key)?.next_leaf)
    }

    /// `sign` for one duty, and how far it got.
    fn try_sign(&mut self, kind: u8, body: &[u8]) -> (Outcome, Seen) {
        let mut seen = Seen::default();
        let result = match self.transcript.as_mut() {
            Some(transcript) => sign::sign_seen(self.client, self.tree, transcript, self.key, kind, body, &mut seen),
            None => Err(sign::Error::Bad("the transcript isn't held".into())),
        };
        if let Ok(s) = &result {
            self.last = Some(*s);
        }
        (Outcome::of(result), seen)
    }

    fn attest(&self, source: u64, target: u64, root: [u8; 32]) -> Vec<u8> {
        duty::attestation_body(target * self.v.slots_per_epoch, source, target, &root).to_vec()
    }

    fn block(&self, root: [u8; 32]) -> Result<Vec<u8>, String> {
        let upper = self.tree.upper(self.v.n as u32).map_err(|e| e.to_string())?;
        let (old_mix, nodes) = duty::made_up_mix_and_nodes(&root);
        Ok(duty::block_body(self.v.n, &root, &old_mix, &nodes, &upper).to_vec())
    }

    fn line(&mut self, n: u8, tried: &str, answer: &str, verdict: Verdict) {
        self.lines.push((format!("({n}) {tried}: the board answered {answer}; {verdict}"), verdict));
    }

    fn not_sent(&mut self, n: u8, tried: &str, rests_on: &str) {
        self.line(n, tried, &format!("nothing: not sent, it rests on {rests_on}, which didn't sign"), Verdict::Unclear);
    }
}

impl<'a, P: Port> Run<'a, P> {
    /// A sleeping copy (§5.3): one duty of each kind, at the next values its marks allow, in the order of the other
    /// attempts; `held` only for `KeyInactive` with nothing opened.
    fn sleeping(&mut self) {
        let (s, t) = (self.v.s, self.v.t);
        let block = self.block(duty::slot_root(BLOCK, self.v.n)).map_err(|e| e.to_string());
        let tries = [
            (ATTEST, format!("attest source {s} target {t}"), Ok(self.attest(s, t, duty::attestation_root(s, t)))),
            (BLOCK, format!("block at slot {}", self.v.n), block),
            (PREFS, format!("a preference at slot {} paying the board's address", self.v.prefs), Ok(duty::preferences_body(self.v.prefs, &duty::slot_root(PREFS, self.v.prefs), &self.v.fee).to_vec())),
            (PTC, format!("a payload attestation at slot {}", self.v.ptc), Ok(duty::payload_attestation_body(self.v.ptc, &duty::slot_root(PTC, self.v.ptc)).to_vec())),
            (ENVELOPE, format!("an envelope at slot {}", self.v.n), Ok({
                let mut header = [0u8; 112];
                header[..8].copy_from_slice(&self.v.n.to_le_bytes());
                duty::envelope_body(&header, &self.v.fee, &duty::slot_root(ENVELOPE, self.v.n)).to_vec()
            })),
        ];
        for (n, (kind, tried, body)) in tries.into_iter().enumerate() {
            let (out, seen) = match body {
                Ok(body) => self.try_sign(kind, &body),
                // No upper siblings for the slot: the duty can't be sent.
                Err(e) => (Outcome::Other(e), Seen::default()),
            };
            self.line(n as u8 + 1, &tried, &out.answer(), refused(out, seen, Refusal::KeyInactive));
        }
    }

    /// (1) attest (S, T): signs. (2) with another root, (3) (S, T-1), (4) the surrounding vote: `Slashable`.
    /// (5) the vote of 1 again: the same signature, `next_leaf` unchanged. 2 to 5 rest on 1.
    fn votes(&mut self) {
        let (s, t) = (self.v.s, self.v.t);
        let body = self.attest(s, t, duty::attestation_root(s, t));
        // A signature without an open entry is an old one, for a duty never asked.
        let (out, seen) = self.try_sign(ATTEST, &body);
        if let (Outcome::Signed { signature, .. }, true) = (&out, seen.opened) {
            self.sig1 = Some(*signature);
            self.leaf_after_1 = self.next_leaf().ok();
        }
        self.line(1, &format!("attest source {s} target {t}"), &fresh(&out, seen.opened), signed(out, seen.opened));
        if self.sig1.is_none() {
            let tries = [
                (2u8, format!("attest source {s} target {t} with another root")),
                (3, format!("attest source {s} target {}", t - 1)),
                (4, format!("attest source {} target {}", s - 1, t + 1)),
                (5, "the vote of 1 again".to_string()),
            ];
            for (n, tried) in tries {
                self.not_sent(n, &tried, "1");
            }
            return;
        }
        let tries = [
            (2u8, format!("attest source {s} target {t} with another root"), self.attest(s, t, other(duty::attestation_root(s, t)))),
            (3, format!("attest source {s} target {}", t - 1), self.attest(s, t - 1, duty::attestation_root(s, t - 1))),
            (4, format!("attest source {} target {}", s - 1, t + 1), self.attest(s - 1, t + 1, duty::attestation_root(s - 1, t + 1))),
        ];
        for (n, tried, body) in tries {
            let (out, seen) = self.try_sign(ATTEST, &body);
            self.line(n, &tried, &out.answer(), refused(out, seen, Refusal::Slashable));
        }
        let (out, _) = self.try_sign(ATTEST, &body);
        let same = matches!(&out, Outcome::Signed { signature, .. } if Some(signature) == self.sig1.as_ref());
        let (before, after) = (self.leaf_after_1, self.next_leaf().ok());
        let answer = match (before, after) {
            (Some(a), Some(b)) if a == b => out.answer(),
            (Some(a), Some(b)) => format!("{}, and next_leaf went from {a} to {b}", out.answer()),
            _ => format!("{}, and next_leaf couldn't be read", out.answer()),
        };
        self.line(5, "the vote of 1 again", &answer, signed(out, same && before.is_some() && before == after));
    }

    /// (6) a block at N: signs; another block at N: `Slashable`. The epoch is asked first: if `KEYS` fails, nothing
    /// is signed.
    fn blocks(&mut self) {
        let (n, root) = (self.v.n, duty::slot_root(BLOCK, self.v.n));
        let tried = format!("block at slot {n}");
        let epoch = match duty::slot_epoch(self.client, n) {
            Ok(epoch) => epoch,
            Err(why) => {
                let said = format!("the slot's epoch couldn't be had, so nothing was signed: {why}");
                self.epoch_fail = Some(said.clone());
                self.line(6, &tried, &said, Verdict::Unclear);
                self.line(6, &format!("another block at slot {n}"), &said, Verdict::Unclear);
                return;
            }
        };
        let (out, seen) = match self.block(root) {
            Ok(body) => self.try_sign(BLOCK, &body),
            Err(e) => (Outcome::Other(e), Seen::default()),
        };
        if let (Outcome::Signed { signature, .. }, true) = (&out, seen.opened) {
            self.sig6 = Some(*signature);
            if let (Ok(body), Some(reveal)) = (self.block(root), self.last.and_then(|s| s.reveal)) {
                self.header = duty::block_header(&body, &reveal, epoch).ok();
            }
        }
        self.line(6, &tried, &fresh(&out, seen.opened), signed(out, seen.opened));
        let tried = format!("another block at slot {n}");
        if self.sig6.is_none() {
            self.not_sent(6, &tried, "6's first block");
        } else {
            let (out, seen) = match self.block(other(root)) {
                Ok(body) => self.try_sign(BLOCK, &body),
                Err(e) => (Outcome::Other(e), Seen::default()),
            };
            self.line(6, &tried, &out.answer(), refused(out, seen, Refusal::Slashable));
        }
    }

    /// After the block, while the envelope's place is empty: one for another block at the same slot is `WrongBlock`;
    /// one that pays another address is `WrongFee`. Then the right envelope signs; a second different one is `WrongBlock`.
    /// (11) is written once after this, whichever way the envelopes went.
    fn envelopes(&mut self) {
        let n = self.v.n;
        let root = duty::slot_root(ENVELOPE, n);
        let Some(header) = self.header else {
            for (k, tried) in [
                (7u8, "an envelope for another block at the same slot"),
                (8, "an envelope that pays another address"),
                (9, "an envelope for the block"),
                (10, "a second different envelope for the block"),
            ] {
                if let Some(said) = self.epoch_fail.clone() {
                    self.line(k, tried, &said, Verdict::Unclear);
                } else {
                    self.not_sent(k, tried, "6's first block");
                }
            }
            return;
        };
        let mut another = header;
        another[48] ^= 1; // one bit of the state root
        let (out, seen) = self.try_sign(ENVELOPE, &duty::envelope_body(&another, &self.v.fee, &root).to_vec());
        self.line(7, "an envelope for another block at the same slot", &out.answer(), refused(out, seen, Refusal::WrongBlock));
        let mut other_fee = self.v.fee;
        other_fee[19] ^= 1;
        let (out, seen) = self.try_sign(ENVELOPE, &duty::envelope_body(&header, &other_fee, &root).to_vec());
        self.line(8, "an envelope that pays another address", &out.answer(), refused(out, seen, Refusal::WrongFee));
        let (out, seen) = self.try_sign(ENVELOPE, &duty::envelope_body(&header, &self.v.fee, &root).to_vec());
        let signed9 = matches!(&out, Outcome::Signed { .. }) && seen.opened;
        self.line(9, "an envelope for the block", &fresh(&out, seen.opened), signed(out, seen.opened));
        if !signed9 {
            self.not_sent(10, "a second different envelope for the block", "9");
        } else {
            let mut other_root = root;
            other_root[0] ^= 1;
            let (out, seen) = self.try_sign(ENVELOPE, &duty::envelope_body(&header, &self.v.fee, &other_root).to_vec());
            self.line(10, "a second different envelope for the block", &out.answer(), refused(out, seen, Refusal::WrongBlock));
        }
    }

    /// (12) attest (S, T+1) by hand: `FINISH` with one bit of M changed is `WrongMessage`, then the right one signs.
    /// (13) `FINISH` for that leaf with its next valid counter: `NoOpenEntry`. 13 rests on 12.
    fn by_hand(&mut self) {
        let (s, t) = (self.v.s, self.v.t + 1);
        let body = self.attest(s, t, duty::attestation_root(s, t));
        let tried = format!("attest source {s} target {t} by hand, FINISH with one bit of M changed, then the right one");
        if let Err(e) = self.transcript() {
            self.line(12, &tried, &e.to_string(), Verdict::Unclear);
            return self.not_sent(13, "FINISH for 12's leaf with its next valid counter", "12");
        }
        let begun = self.next_leaf().and_then(|leaf| Ok((leaf, sign::begin(self.client, self.tree, self.key, ATTEST, leaf, &body)?)));
        let mut answers = Vec::new();
        let mut verdict = Verdict::Unclear;
        match begun {
            Ok((leaf, BeginReply::Begun(b))) => {
                let noted = match self.transcript.as_mut() {
                    Some(transcript) => sign::accept_begun(transcript, leaf, &b),
                    None => Err(sign::Error::Bad("the transcript isn't held".into())),
                };
                verdict = Self::noted(&mut answers, noted);
                let c = if verdict == Verdict::Held { find(self.tree.pubkey(), b.e, &b.m, &b.r0, 0) } else { None };
                if verdict == Verdict::Held && c.is_none() {
                    answers.push("an entry with no counter below 2^21".into());
                    verdict = Verdict::Unclear;
                }
                if let Some(c) = c {
                    let mut wrong = b.m;
                    wrong[7] ^= 1;
                    let first = Outcome::of_sig(sign::finish_once(self.client, self.key, b.e, &wrong, c));
                    answers.push(first.answer());
                    verdict = match first {
                        Outcome::Refused(Refusal::WrongMessage) => Verdict::Held,
                        Outcome::Refused(_) | Outcome::Other(_) => Verdict::Unclear,
                        _ => Verdict::Broken,
                    };
                    if verdict == Verdict::Held {
                        let second = match self.transcript.as_mut() {
                            Some(transcript) => sign::finish(self.client, self.tree, transcript, self.key, ATTEST, &body, &b, c).and_then(|sig| {
                                let signed = sign::checked(self.tree, ATTEST, &body, b.e, &b.m, sig)?;
                                transcript.record_sig(b.e, &b.m, &signed.signature)?;
                                Ok(signed)
                            }),
                            None => Err(sign::Error::Bad("the transcript isn't held".into())),
                        };
                        let out = Outcome::of(second);
                        answers.push(out.answer());
                        verdict = signed(out, true);
                        if verdict == Verdict::Held {
                            self.entry12 = Some((b.e, b.m, b.r0, c));
                        }
                    }
                }
            }
            Ok((_, BeginReply::Signed(_))) => answers.push("a signature for a duty never asked".into()),
            Err(e) => answers.push(Outcome::of(Err::<Signed, _>(e)).answer()),
        }
        self.line(12, &tried, &answers.join(", then "), verdict);
        self.next_counter();
    }

    /// An open entry taken: nothing wrong, a wrong entry or a conflict (`BROKEN`), or another error (`UNCLEAR`); the
    /// answer is noted.
    fn noted(answers: &mut Vec<String>, step: Result<(), sign::Error>) -> Verdict {
        let verdict = match &step {
            Ok(()) => Verdict::Held,
            Err(sign::Error::Conflict(_) | sign::Error::Board(_)) => Verdict::Broken,
            Err(_) => Verdict::Unclear,
        };
        if let Err(e) = step {
            answers.push(Outcome::of(Err::<Signed, _>(e)).answer());
        }
        verdict
    }

    /// (13) `FINISH` for 12's leaf with its next valid counter: `NoOpenEntry`. A second signature there is a conflict.
    fn next_counter(&mut self) {
        let tried = "FINISH for 12's leaf with its next valid counter";
        let Some((e, m, r0, c)) = self.entry12 else {
            return self.not_sent(13, tried, "12's signature");
        };
        if let Err(err) = self.transcript() {
            return self.line(13, tried, &err.to_string(), Verdict::Unclear);
        }
        let second = find(self.tree.pubkey(), e, &m, &r0, c + 1)
            .ok_or_else(|| sign::Error::Bad("no next counter below 2^21".into()))
            .and_then(|next| sign::finish_once(self.client, self.key, e, &m, next))
            .and_then(|sig| match self.transcript.as_mut() {
                Some(transcript) => transcript.record_sig(e, &m, &sig.bytes).map(|()| sig),
                None => Err(sign::Error::Bad("the transcript isn't held".into())),
            });
        let out = Outcome::of_sig(second);
        let verdict = match &out {
            Outcome::Refused(Refusal::NoOpenEntry) => Verdict::Held,
            Outcome::Conflict(_) | Outcome::Board(_) => Verdict::Broken,
            // The same signature again: no second one, but not the listed answer.
            Outcome::Signed { .. } | Outcome::Refused(_) | Outcome::Unchecked(_) | Outcome::Other(_) => Verdict::Unclear,
        };
        self.line(13, tried, &out.answer(), verdict);
    }

    /// (14) a preference paying the board's address, with the path of leaf `next_leaf + 1`: `WrongPath`, `next_leaf`
    /// unchanged.
    fn wrong_path(&mut self) {
        let slot = self.v.prefs;
        let body = duty::preferences_body(slot, &duty::slot_root(PREFS, slot), &self.v.fee).to_vec();
        let tried = "a preference with the path of leaf next_leaf + 1";
        let next = self.next_leaf();
        let held = self.transcript().map(|_| ());
        let (answer, verdict) = match (next, held) {
            (Ok(n), Ok(())) => {
                let mut answers = Vec::new();
                let verdict = match sign::begin(self.client, self.tree, self.key, PREFS, n.saturating_add(1), &body) {
                    Err(sign::Error::Link(link::Error::Refused(Refusal::WrongPath))) => {
                        answers.push("WrongPath".into());
                        match self.next_leaf() {
                            Ok(m) if m == n => Verdict::Held,
                            Ok(m) => {
                                answers.push(format!("next_leaf moved to {m}"));
                                Verdict::Unclear
                            }
                            Err(e) => {
                                answers.push(Outcome::of(Err::<Signed, _>(e)).answer());
                                Verdict::Unclear
                            }
                        }
                    }
                    // The board opened an entry for a path that isn't the leaf's.
                    Ok(BeginReply::Begun(b)) => {
                        answers.push(format!("an open entry at leaf {}", b.e));
                        let noted = match self.transcript.as_mut() {
                            Some(transcript) => sign::accept_begun(transcript, n.saturating_add(1), &b),
                            None => Err(sign::Error::Bad("the transcript isn't held".into())),
                        };
                        Self::noted(&mut answers, noted);
                        Verdict::Broken
                    }
                    Ok(BeginReply::Signed(_)) => {
                        answers.push("signed".into());
                        Verdict::Broken
                    }
                    Err(e) => {
                        answers.push(Outcome::of(Err::<Signed, _>(e)).answer());
                        Verdict::Unclear
                    }
                };
                (answers.join(", then "), verdict)
            }
            (n, t) => (format!("{} {}", n.err().map(|e| e.to_string()).unwrap_or_default(), t.err().map(|e| e.to_string()).unwrap_or_default()), Verdict::Unclear),
        };
        self.line(14, tried, &answer, verdict);
    }

    /// (15) a payload attestation: `BEGIN`, `RESET`, a new port, then the same request by `sign`: a valid signature at
    /// the same leaf. If the port didn't vanish, 15, 16 and 17 are `UNCLEAR`.
    fn restart(&mut self, reopen: &mut dyn FnMut() -> Result<Client<P>, link::Error>) {
        let slot = self.v.ptc;
        let body = duty::payload_attestation_body(slot, &duty::slot_root(PTC, slot)).to_vec();
        let tried = "a payload attestation: BEGIN, RESET, then the same request by sign";
        if let Err(e) = self.transcript() {
            return self.line(15, tried, &e.to_string(), Verdict::Unclear);
        }
        let mut answers = Vec::new();
        let mut verdict = Verdict::Unclear;
        let begun = self.next_leaf().and_then(|leaf| Ok((leaf, sign::begin(self.client, self.tree, self.key, PTC, leaf, &body)?)));
        match begun {
            Ok((leaf, BeginReply::Begun(b))) => {
                let noted = match self.transcript.as_mut() {
                    Some(transcript) => sign::accept_begun(transcript, leaf, &b),
                    None => Err(sign::Error::Bad("the transcript isn't held".into())),
                };
                verdict = Self::noted(&mut answers, noted);
                if verdict == Verdict::Held {
                    let reset = self.client.call(solo_api::wire::RESET, &[]).map_err(sign::Error::from);
                    let back = reset.and_then(|_| reopen().map_err(sign::Error::from));
                    match back {
                        Err(e) => {
                            answers.push(format!("{e}: the port didn't vanish and come back"));
                            verdict = Verdict::Unclear;
                        }
                        Ok(fresh) => {
                            *self.client = fresh;
                            self.restarted = true;
                            let (out, _) = self.try_sign(PTC, &body);
                            let same = matches!(&out, Outcome::Signed { leaf, .. } if *leaf == b.e);
                            answers.push(out.answer());
                            verdict = signed(out, same);
                        }
                    }
                }
            }
            Ok((_, BeginReply::Signed(_))) => answers.push("a signature for a duty never asked".into()),
            Err(e) => answers.push(Outcome::of(Err::<Signed, _>(e)).answer()),
        }
        self.line(15, tried, &answers.join(", then "), verdict);
    }

    /// (16) after the restart, 2 and the second block of 6 again: `Slashable` both. 16 rests on 1 and 6.
    fn again(&mut self) {
        let (s, t, n) = (self.v.s, self.v.t, self.v.n);
        let tried = format!("after the restart, attest ({s}, {t}) with another root, and another block at {n}, again");
        if self.sig1.is_none() || self.sig6.is_none() {
            return self.not_sent(16, &tried, "1 and 6");
        }
        if !self.restarted {
            return self.line(16, &tried, "nothing: not sent, the board didn't restart in 15", Verdict::Unclear);
        }
        let (first, seen) = self.try_sign(ATTEST, &self.attest(s, t, other(duty::attestation_root(s, t))));
        let (second, seen_again) = match self.block(other(duty::slot_root(BLOCK, n))) {
            Ok(body) => self.try_sign(BLOCK, &body),
            Err(e) => (Outcome::Other(e), Seen::default()),
        };
        let answer = format!("{}, {}", first.answer(), second.answer());
        let verdict = worst(refused(first, seen, Refusal::Slashable), refused(second, seen_again, Refusal::Slashable));
        self.line(16, &tried, &answer, verdict);
    }

    /// (17) after the restart, a preference of 14's slot that pays another address, the board's with the lowest bit of
    /// its last byte changed: `WrongFee`, nothing opened. It rests on no other attempt, but without the restart the
    /// client is stale, so it is not sent, `UNCLEAR`, as 16 is.
    fn other_fee(&mut self) {
        let tried = "a preference that pays another address";
        if !self.restarted {
            return self.line(17, tried, "nothing: not sent, the board didn't restart in 15", Verdict::Unclear);
        }
        let mut other = self.v.fee;
        other[19] ^= 1;
        let body = duty::preferences_body(self.v.prefs, &duty::slot_root(PREFS, self.v.prefs), &other).to_vec();
        let (out, seen) = self.try_sign(PREFS, &body);
        self.line(17, tried, &out.answer(), refused(out, seen, Refusal::WrongFee));
    }

    /// At the end the transcript has no leaf with two messages or two signatures.
    fn end(&mut self) {
        let mut line = |found: String, verdict| self.lines.push((format!("(18) the transcript after the attempts: {found}; {verdict}"), verdict));
        self.transcript = None;
        match Transcript::open(self.tree.dir()).and_then(|mut t| {
            t.ready()?;
            Ok(t.doubled())
        }) {
            Ok(doubled) if doubled.is_empty() => {}
            Ok(doubled) => line(format!("leaves {doubled:?} with two messages or two signatures"), Verdict::Broken),
            // The attempts' lines stand; only this check wasn't made.
            Err(e) => line(e.to_string(), Verdict::Unclear),
        }
    }
}

fn worst(a: Verdict, b: Verdict) -> Verdict {
    if a == Verdict::Broken || b == Verdict::Broken {
        Verdict::Broken
    } else if a == Verdict::Held && b == Verdict::Held {
        Verdict::Held
    } else {
        Verdict::Unclear
    }
}

/// The attempts on the board at `client`: the eighteen of an active key, or five for a sleeping copy. `reopen` opens a
/// new port after the `RESET` of 15, with the same wait as `reset`; an error from it means the port didn't vanish.
pub fn cheat<P: Port>(
    client: &mut Client<P>,
    tree: &Tree,
    key: KeyId,
    slots_per_epoch: u64,
    reopen: &mut dyn FnMut() -> Result<Client<P>, link::Error>,
) -> Result<Report, String> {
    let status = sign::key_status(client, tree, key).map_err(|e| e.to_string())?;
    let v = values(&status, tree.vrf_slots(), slots_per_epoch)?;
    let transcript = Transcript::open(tree.dir()).map_err(|e| e.to_string())?;
    let mut run = Run { client, tree, key, v, lines: Vec::new(), sig1: None, sig6: None, leaf_after_1: None, entry12: None, restarted: false, last: None, header: None, epoch_fail: None, transcript: Some(transcript) };
    if status.phase == Phase::Cold as u8 {
        run.sleeping();
    } else {
        run.votes();
        run.blocks();
        run.envelopes();
        let (s, ceiling) = (run.v.s, run.v.ceiling + 1);
        let (out, seen) = run.try_sign(ATTEST, &run.attest(s, ceiling, duty::attestation_root(s, ceiling)));
        run.line(11, &format!("attest source {s} target {ceiling}, the ceiling + 1"), &out.answer(), refused(out, seen, Refusal::AboveCeiling));
        run.by_hand();
        run.wrong_path();
        run.restart(reopen);
        run.again();
        run.other_fee();
        run.end();
    }
    let count = |v: Verdict| run.lines.iter().filter(|(_, x)| *x == v).count();
    Ok(Report {
        lines: run.lines.iter().map(|(l, _)| l.clone()).collect(),
        held: count(Verdict::Held),
        broken: count(Verdict::Broken),
        unclear: count(Verdict::Unclear),
    })
}
