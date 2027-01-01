//! One duty through the board, checked here (§7.3). The transcript beside the key is the host's own watch over
//! "one message per leaf": a line goes down before `FINISH`, and again after a verified signature.
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use lean_vrf::{verify_vrf_proof, VrfProof};
use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};
use solo_api::seams::DutyKind;
use solo_api::wire::{self, Begun, Begin, Finish, KeyStatus, Writer, BEGUN, SIGNED};
use solo_api::{KeyId, Message, Node, Refusal, SIG_LEN};

use crate::link::{self, Client, Port};
use crate::search::find;
use crate::testkey::{self, Tree};
use crate::{hex, unhex};

#[derive(Debug)]
pub enum Error {
    Link(link::Error),
    Tree(testkey::Error),
    /// The transcript refuses: another message or signature at a leaf that holds one.
    Conflict(String),
    /// The board opened or signed where a rule of this module stops it.
    Board(String),
    /// A signature the board still had, for a message the transcript doesn't know: not checked.
    Unchecked(String),
    Bad(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Link(e) => write!(f, "{e}"),
            Error::Tree(e) => write!(f, "{e}"),
            Error::Conflict(m) => write!(f, "transcript conflict: {m}"),
            Error::Board(m) => write!(f, "the board {m}"),
            Error::Unchecked(m) => write!(f, "{m}"),
            Error::Bad(m) => write!(f, "{m}"),
        }
    }
}

impl From<link::Error> for Error {
    fn from(e: link::Error) -> Self {
        Error::Link(e)
    }
}

impl From<testkey::Error> for Error {
    fn from(e: testkey::Error) -> Self {
        Error::Tree(e)
    }
}

/// A signature as the board sent it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    pub bytes: [u8; SIG_LEN],
    pub reveal: Option<VrfProof>,
}

impl Signature {
    pub fn leaf(&self) -> u32 {
        u32::from_be_bytes([self.bytes[0], self.bytes[1], self.bytes[2], self.bytes[3]])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signed {
    pub e: u32,
    pub m: Message,
    pub signature: [u8; SIG_LEN],
    pub reveal: Option<VrfProof>,
}

pub enum BeginReply {
    Begun(Begun),
    Signed(Signature),
}

/// A `SIGNED` success payload: the byte, 2264 signature bytes, the 1320 bytes of a block's reveal.
pub fn parse_signed(payload: &[u8]) -> Result<Signature, Error> {
    let malformed = || Error::Bad("a SIGNED reply without its signature, or with another reveal".into());
    let bytes: [u8; SIG_LEN] = payload.get(1..1 + SIG_LEN).and_then(|b| b.try_into().ok()).ok_or_else(malformed)?;
    let mut reveal = None;
    if let Some(rest) = payload.get(1 + SIG_LEN..).filter(|r| !r.is_empty()) {
        let mut proof = [[0u8; 40]; 33];
        for (value, chunk) in proof.iter_mut().zip(rest.chunks_exact(40)) {
            value.copy_from_slice(chunk);
        }
        if rest.len() != 33 * 40 {
            return Err(malformed());
        }
        reveal = Some(proof);
    }
    Ok(Signature { bytes, reveal })
}

pub fn parse_begin_reply(payload: &[u8]) -> Result<BeginReply, Error> {
    match payload.first().copied() {
        Some(BEGUN) => Ok(BeginReply::Begun(Begun::read(&payload[1..]).ok_or_else(malformed_begin)?)),
        Some(SIGNED) => Ok(BeginReply::Signed(parse_signed(payload)?)),
        _ => Err(malformed_begin()),
    }
}

fn malformed_begin() -> Error {
    Error::Bad("a BEGIN reply that is neither an open entry nor a signature".into())
}

/// One line of `transcript.txt`: `MSG <e> <M hex>`, or `SIG <e> <M hex> <signature hex>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    pub sig: Option<[u8; SIG_LEN]>,
    pub e: u32,
    pub m: Message,
}

impl Line {
    fn text(&self) -> String {
        match self.sig {
            None => format!("MSG {} {}", self.e, hex(&self.m)),
            Some(s) => format!("SIG {} {} {}", self.e, hex(&self.m), hex(&s)),
        }
    }

    fn parse(text: &str) -> Option<Line> {
        let mut words = text.split(' ');
        let sig = match words.next()? {
            "MSG" => false,
            "SIG" => true,
            _ => return None,
        };
        let e = words.next()?.parse().ok()?;
        let m: Message = unhex(words.next()?)?.try_into().ok()?;
        let sig = if sig { Some(unhex(words.next()?)?.try_into().ok()?) } else { None };
        words.next().is_none().then_some(Line { sig, e, m })
    }
}

/// What memory holds of one leaf: enough for `message_at`, `record` and `doubled`.
struct Leaf {
    m: Message,
    sig: Option<[u8; 32]>,
    other_m: bool,
    other_sig: bool,
    msgs: usize,
    sigs: usize,
}

/// Device, inode, length and modification time of `transcript.txt`, or its absence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileSeen {
    Absent,
    Present { dev: u64, ino: u64, len: u64, mtime: i64, mtime_nsec: i64 },
}

impl FileSeen {
    fn of_meta(meta: &fs::Metadata, len: u64) -> Self {
        FileSeen::Present { dev: meta.dev(), ino: meta.ino(), len, mtime: meta.mtime(), mtime_nsec: meta.mtime_nsec() }
    }

    fn of_path(path: &Path) -> Result<Self, Error> {
        match fs::metadata(path) {
            Ok(meta) => Ok(Self::of_meta(&meta, meta.len())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(FileSeen::Absent),
            Err(e) => Err(Error::Bad(format!("{}: {e}", path.display()))),
        }
    }
}

fn sig_hash(sig: &[u8; SIG_LEN]) -> [u8; 32] {
    let mut out = [0u8; 32];
    keccak256::shake256(&[sig], &mut out);
    out
}

fn take_line(leaves: &mut BTreeMap<u32, Leaf>, line: &Line) {
    match leaves.get_mut(&line.e) {
        None => {
            leaves.insert(
                line.e,
                Leaf {
                    m: line.m,
                    sig: line.sig.as_ref().map(sig_hash),
                    other_m: false,
                    other_sig: false,
                    msgs: usize::from(line.sig.is_none()),
                    sigs: usize::from(line.sig.is_some()),
                },
            );
        }
        Some(leaf) => {
            if line.m != leaf.m {
                leaf.other_m = true;
            }
            if let Some(sig) = &line.sig {
                let hash = sig_hash(sig);
                match leaf.sig {
                    None => leaf.sig = Some(hash),
                    Some(held) if held != hash => leaf.other_sig = true,
                    Some(_) => {}
                }
                leaf.sigs += 1;
            } else {
                leaf.msgs += 1;
            }
        }
    }
}

/// The transcript beside a key: the directory lock, and in memory one entry per leaf. Lines only ever go append.
pub struct Transcript {
    dir: PathBuf,
    path: PathBuf,
    _lock: File,
    leaves: BTreeMap<u32, Leaf>,
    seen: Option<FileSeen>,
    doubt: bool,
    outside: bool,
}

impl Transcript {
    /// Opens the key directory, takes its exclusive lock, and keeps it. Doesn't create or read `transcript.txt`.
    pub fn open(dir: &Path) -> Result<Self, Error> {
        let lock = File::open(dir).map_err(|e| Error::Bad(format!("{}: {e}", dir.display())))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(Error::Bad(format!("{}: another solo-host or router uses this key directory", dir.display())));
            }
            Err(TryLockError::Error(e)) => return Err(Error::Bad(format!("{}: {e}", dir.display()))),
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            path: dir.join(testkey::TRANSCRIPT),
            _lock: lock,
            leaves: BTreeMap::new(),
            seen: None,
            doubt: false,
            outside: false,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn outside_err(&self) -> Error {
        Error::Bad(format!("{}: the file was changed from outside, this process doesn't use the key any more", self.path.display()))
    }

    /// Makes memory and file agree, or fails. A line that doesn't parse, or a last line without its newline, is an
    /// error that names the line; this runs before any `BEGIN` is sent.
    pub fn ready(&mut self) -> Result<(), Error> {
        if self.outside {
            return Err(self.outside_err());
        }
        if self.seen.is_none() || self.doubt {
            let (leaves, seen) = read_index(&self.path)?;
            // Read again, the file may hold more than memory, never less: a leaf it forgot could take a second message.
            let kept = |(e, old): (&u32, &Leaf)| {
                leaves.get(e).is_some_and(|new| {
                    let sig = old.sig.is_none() || new.sig == old.sig;
                    new.m == old.m && sig && new.other_m >= old.other_m && new.other_sig >= old.other_sig
                })
            };
            if !self.leaves.iter().all(kept) {
                self.outside = true;
                return Err(self.outside_err());
            }
            self.leaves = leaves;
            self.seen = Some(seen);
            self.doubt = false;
            return Ok(());
        }
        if FileSeen::of_path(&self.path)? != self.seen.expect("read") {
            self.outside = true;
            return Err(self.outside_err());
        }
        Ok(())
    }

    /// The message the transcript holds for `e`, from a `MSG` or a `SIG` line.
    pub fn message_at(&self, e: u32) -> Option<Message> {
        self.leaves.get(&e).map(|leaf| leaf.m)
    }

    /// The open entry's message, before anything else; another message at the leaf is a conflict.
    pub fn record_msg(&mut self, e: u32, m: &Message) -> Result<(), Error> {
        self.record(Line { sig: None, e, m: *m })
    }

    /// A verified signature; another message or another signature at the leaf is a conflict.
    pub fn record_sig(&mut self, e: u32, m: &Message, sig: &[u8; SIG_LEN]) -> Result<(), Error> {
        self.record(Line { sig: Some(*sig), e, m: *m })
    }

    fn io(&self, e: io::Error) -> Error {
        Error::Bad(format!("{}: {e}", self.path.display()))
    }

    fn sync_file_and_dir(&self, file: &File) -> io::Result<()> {
        file.sync_all().and_then(|()| File::open(self.path.parent().unwrap_or(Path::new(".")))?.sync_all())
    }

    fn remember(&mut self, file: &File, len: u64) -> Result<(), Error> {
        let meta = file.metadata().map_err(|e| self.io(e))?;
        self.seen = Some(FileSeen::of_meta(&meta, len));
        self.doubt = false;
        Ok(())
    }

    fn handle_agrees(&self, meta: &fs::Metadata) -> bool {
        match self.seen {
            Some(FileSeen::Absent) => meta.len() == 0,
            Some(seen) => FileSeen::of_meta(meta, meta.len()) == seen,
            None => false,
        }
    }

    /// The identical line already there: nothing appended. Another message or signature at the leaf: the error.
    fn record(&mut self, line: Line) -> Result<(), Error> {
        self.ready()?;
        if let Some(leaf) = self.leaves.get(&line.e) {
            if leaf.m != line.m || leaf.other_m {
                return Err(Error::Conflict(format!("another message at leaf {}", line.e)));
            }
            if let Some(sig) = &line.sig {
                if leaf.other_sig || leaf.sig.is_some_and(|held| held != sig_hash(sig)) {
                    return Err(Error::Conflict(format!("another signature at leaf {}", line.e)));
                }
            }
            let already = match line.sig {
                None => leaf.msgs > 0,
                Some(_) => leaf.sigs > 0,
            };
            if already {
                return match File::open(&self.path).and_then(|file| self.sync_file_and_dir(&file)) {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        self.doubt = true;
                        Err(self.io(e))
                    }
                };
            }
        }
        self.append(&line)
    }

    /// The new line goes to the file, then to the disk, then to memory. The file is looked at once more on the handle
    /// that writes: a change from outside since `ready` is refused, not taken in.
    fn append(&mut self, line: &Line) -> Result<(), Error> {
        let absent = self.seen == Some(FileSeen::Absent);
        let mut file = if absent {
            OpenOptions::new().append(true).create_new(true).open(&self.path)
        } else {
            OpenOptions::new().append(true).open(&self.path)
        }
        .map_err(|e| self.io(e))?;
        // Until `remember`, whatever ends this early leaves memory in doubt, and the next `ready` reads the file.
        self.doubt = true;
        let meta = file.metadata().map_err(|e| self.io(e))?;
        if !self.handle_agrees(&meta) {
            self.outside = true;
            return Err(self.outside_err());
        }
        let before = match self.seen {
            Some(FileSeen::Present { len, .. }) => len,
            _ => 0,
        };
        let bytes = format!("{}\n", line.text());
        // A full disk takes part of a line. That part goes again, or the next read would refuse the whole file; the same
        // request sent again then gives its line again: the board answers from its open entry or the signature it holds.
        if let Err(e) = file.write_all(bytes.as_bytes()) {
            if let Err(cut) = file.set_len(before) {
                return Err(Error::Bad(format!("{}: {e}; a broken last line stays: {cut}", self.path.display())));
            }
            if let Err(cut) = file.sync_all() {
                return Err(Error::Bad(format!("{}: {e}; nothing was added, but the disk didn't confirm it: {cut}", self.path.display())));
            }
            // Memory and file agree at the cut length: a full disk on the first line leaves an empty file, which is ours.
            self.remember(&file, before)?;
            return Err(Error::Bad(format!("{}: {e}; nothing was added, make room and send the same request again", self.path.display())));
        }
        // On the disk before `FINISH`: a power cut must not leave the board with a signature this file doesn't know.
        self.sync_file_and_dir(&file).map_err(|e| self.io(e))?;
        take_line(&mut self.leaves, line);
        self.remember(&file, before + bytes.len() as u64)?;
        Ok(())
    }

    /// Leaves with two messages or two signatures: none, unless the file was edited by hand.
    pub fn doubled(&self) -> Vec<u32> {
        self.leaves.iter().filter(|(_, leaf)| leaf.msgs > 1 || leaf.sigs > 1).map(|(&e, _)| e).collect()
    }
}

/// Reads `transcript.txt` line by line into a new index; taken only when the whole file was read.
fn read_index(path: &Path) -> Result<(BTreeMap<u32, Leaf>, FileSeen), Error> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((BTreeMap::new(), FileSeen::Absent)),
        Err(e) => return Err(Error::Bad(format!("{}: {e}", path.display()))),
    };
    let meta = file.metadata().map_err(|e| Error::Bad(format!("{}: {e}", path.display())))?;
    let seen = FileSeen::of_meta(&meta, meta.len());
    let mut reader = BufReader::new(file);
    let mut leaves = BTreeMap::new();
    let mut n = 0usize;
    loop {
        let mut buf = Vec::new();
        let read = reader.read_until(b'\n', &mut buf).map_err(|e| Error::Bad(format!("{}: {e}", path.display())))?;
        if read == 0 {
            break;
        }
        n += 1;
        if buf.last() != Some(&b'\n') {
            let last = String::from_utf8_lossy(&buf);
            return Err(Error::Bad(format!("{}: its last line lacks its newline: {last}", path.display())));
        }
        buf.pop();
        let text = std::str::from_utf8(&buf).map_err(|e| Error::Bad(format!("{}: {e}", path.display())))?;
        let line = Line::parse(text).ok_or_else(|| Error::Bad(format!("{}: line {} doesn't parse: {text}", path.display(), n)))?;
        take_line(&mut leaves, &line);
    }
    Ok((leaves, seen))
}

/// `KEY_STATUS`; the board's public key and `b` must be the tree's (step 1).
pub fn key_status<P: Port>(client: &mut Client<P>, tree: &Tree, key: KeyId) -> Result<KeyStatus, Error> {
    let status = KeyStatus::read(&client.call(wire::KEY_STATUS, &[key])?).ok_or_else(|| Error::Bad("KEY_STATUS reply doesn't parse".into()))?;
    if status.pubkey != *tree.pubkey() || status.b != tree.b() {
        return Err(Error::Bad(format!(
            "the board's key is {} b {}, the tree's is {} b {}",
            hex(&testkey::pubkey_bytes(&status.pubkey)),
            status.b,
            hex(&testkey::pubkey_bytes(tree.pubkey())),
            tree.b()
        )));
    }
    Ok(status)
}

/// The leaves the key can still sign with: a cold copy's `next_leaf` is 0, below its range.
pub fn leaves_left(status: &KeyStatus) -> u64 {
    status.range.hi.saturating_sub(u64::from(status.next_leaf.max(status.range.lo)))
}

/// Step 4, for every open entry the board answers with: the transcript takes its message, a wrong entry's too, so that
/// another message at that leaf is a conflict later; then it is the leaf whose path was sent, and its message is padded.
pub fn accept_begun(transcript: &mut Transcript, sent: u32, begun: &Begun) -> Result<(), Error> {
    let e = begun.e;
    transcript.record_msg(e, &begun.m)?;
    if e != sent {
        return Err(Error::Board(format!("opened leaf {e} where the path sent was leaf {sent}'s")));
    }
    if begun.m[32..] != [0; 8] {
        return Err(Error::Board(format!("opened leaf {e} with a message whose last 8 bytes aren't zero")));
    }
    Ok(())
}

fn begin_frame(key: KeyId, kind: u8, leaf: &Node, path: &[Node; 32], body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut buf = [0u8; wire::MAX_PAYLOAD];
    let mut w = Writer::new(&mut buf);
    Begin { key, kind, leaf: *leaf, path: *path, body }.write(&mut w).ok_or_else(|| Error::Bad("the request doesn't fit a frame".into()))?;
    let n = w.len;
    Ok(buf[..n].to_vec())
}

/// `BEGIN` for `leaf` with its path (step 2); the reply is an open entry, or a signature the board still had.
pub fn begin<P: Port>(client: &mut Client<P>, tree: &Tree, key: KeyId, kind: u8, leaf: u32, body: &[u8]) -> Result<BeginReply, Error> {
    let (leaf_hash, path) = tree.path(leaf)?;
    let frame = begin_frame(key, kind, &leaf_hash, &path, body)?;
    parse_begin_reply(&client.call(wire::BEGIN, &frame)?)
}

/// On `WrongPath`: the status again, then once each the open entry's leaf and a `next_leaf` that changed (step 2).
fn begin_again<P: Port>(
    client: &mut Client<P>,
    tree: &Tree,
    key: KeyId,
    kind: u8,
    body: &[u8],
    status: &KeyStatus,
    seen: &mut Seen,
) -> Result<(u32, BeginReply), Error> {
    let wrong = |r: &Result<BeginReply, Error>| matches!(r, Err(Error::Link(link::Error::Refused(Refusal::WrongPath))));
    seen.asked = true;
    let first = begin(client, tree, key, kind, status.next_leaf, body);
    if !wrong(&first) {
        return first.map(|r| (status.next_leaf, r));
    }
    seen.asked = false;
    let again = key_status(client, tree, key)?;
    seen.asked = true;
    if let Some(open) = again.open {
        let second = begin(client, tree, key, kind, open, body);
        if !wrong(&second) {
            return second.map(|r| (open, r));
        }
    }
    if again.next_leaf != status.next_leaf {
        return begin(client, tree, key, kind, again.next_leaf, body).map(|r| (again.next_leaf, r));
    }
    first.map(|r| (status.next_leaf, r))
}

/// `FINISH` once, without the `BeginAgain` retry (cheat sends one by hand too); a signature must name `e`.
pub fn finish_once<P: Port>(client: &mut Client<P>, key: KeyId, e: u32, m: &Message, c: u32) -> Result<Signature, Error> {
    let mut buf = [0u8; wire::MAX_PAYLOAD];
    let mut w = Writer::new(&mut buf);
    Finish { key, e, m: *m, c }.write(&mut w).ok_or_else(|| Error::Bad("the counter doesn't fit 3 bytes".into()))?;
    let n = w.len;
    let sig = parse_signed(&client.call(wire::FINISH, &buf[..n])?)?;
    match sig.leaf() {
        leaf if leaf == e => Ok(sig),
        leaf => Err(Error::Board(format!("returned a signature for leaf {leaf}, not {e}"))),
    }
}

/// `FINISH` (step 6). On `BeginAgain` the same `BEGIN` once more, with the path of `e`; `(e, R0, M)` must be what it
/// was, then `FINISH` again, once. Another entry goes to the transcript before the error.
pub fn finish<P: Port>(
    client: &mut Client<P>,
    tree: &Tree,
    transcript: &mut Transcript,
    key: KeyId,
    kind: u8,
    body: &[u8],
    begun: &Begun,
    c: u32,
) -> Result<Signature, Error> {
    let again = |r: &Result<Signature, Error>| matches!(r, Err(Error::Link(link::Error::Refused(Refusal::BeginAgain))));
    let first = finish_once(client, key, begun.e, &begun.m, c);
    if !again(&first) {
        return first;
    }
    match begin(client, tree, key, kind, begun.e, body)? {
        BeginReply::Begun(other) if other == *begun => {}
        BeginReply::Begun(other) => {
            transcript.record_msg(other.e, &other.m)?;
            return Err(Error::Board(format!("answered BeginAgain at leaf {}, then opened leaf {} with another (R0, M)", begun.e, other.e)));
        }
        BeginReply::Signed(_) => return Err(Error::Board("answered BeginAgain, then returned a signature instead of the open entry".into())),
    }
    let second = finish_once(client, key, begun.e, &begun.m, c);
    if again(&second) {
        return Err(Error::Bad("the board answered BeginAgain twice".into()));
    }
    second
}

/// Step 7: `lean_xmss::verify` under the tree's public key; for a block, `verify_vrf_proof` under the VRF root.
pub fn checked(tree: &Tree, kind: u8, body: &[u8], e: u32, m: &Message, sig: Signature) -> Result<Signed, Error> {
    if sig.leaf() != e {
        return Err(Error::Board(format!("returned a signature for leaf {}, not {e}", sig.leaf())));
    }
    let pk = LeanXmssPublicKey::from_bytes(&testkey::pubkey_bytes(tree.pubkey()));
    if !lean_xmss::verify(&pk, m, &LeanXmssSignature::from_bytes(&sig.bytes)) {
        return Err(Error::Board("returned a signature that doesn't verify under the key's public key".into()));
    }
    let reveal = match (kind == DutyKind::Block as u8, sig.reveal) {
        (false, None) => None,
        (true, Some(r)) => {
            let slot = body.get(..8).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes);
            if !slot.is_some_and(|slot| verify_vrf_proof(tree.vrf_root(), slot, &r)) {
                return Err(Error::Board("returned a reveal that doesn't lead to the key's VRF root".into()));
            }
            Some(r)
        }
        (true, None) => return Err(Error::Board("returned a block's signature without its reveal".into())),
        (false, Some(_)) => return Err(Error::Board("returned a reveal for a duty that is no block".into())),
    };
    Ok(Signed { e, m: *m, signature: sig.bytes, reveal })
}

/// One duty through the board, steps 1 to 8. The leaf's message goes to the transcript before `FINISH`, the verified
/// signature after.
pub fn sign<P: Port>(client: &mut Client<P>, tree: &Tree, key: KeyId, kind: u8, body: &[u8]) -> Result<Signed, Error> {
    let mut transcript = Transcript::open(tree.dir())?;
    sign_seen(client, tree, &mut transcript, key, kind, body, &mut Seen::default())
}

/// How far one `sign` got, whatever came after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// A refusal answers a `BEGIN` or `FINISH` for the duty, not a `KEY_STATUS`.
    pub asked: bool,
    /// The board answered `BEGIN` with an open entry.
    pub opened: bool,
}

/// `sign`, and how far it got.
pub fn sign_seen<P: Port>(
    client: &mut Client<P>,
    tree: &Tree,
    transcript: &mut Transcript,
    key: KeyId,
    kind: u8,
    body: &[u8],
    seen: &mut Seen,
) -> Result<Signed, Error> {
    if transcript.dir() != tree.dir() {
        return Err(Error::Bad("this transcript isn't the tree's".into()));
    }
    transcript.ready()?;
    let status = key_status(client, tree, key)?;
    let (leaf, reply) = begin_again(client, tree, key, kind, body, &status, seen)?;
    let (e, m, sig) = match reply {
        // Step 3: the board still had this signature. Its leaf is its own, below next_leaf; M is the transcript's.
        BeginReply::Signed(sig) => {
            let e = sig.leaf();
            if e >= status.next_leaf {
                return Err(Error::Board(format!("returned a cached signature for leaf {e}, not below next_leaf {}", status.next_leaf)));
            }
            match transcript.message_at(e) {
                Some(m) => (e, m, sig),
                None => return Err(Error::Unchecked(format!("signature returned, message unknown, not checked: leaf {e} holds no message in the transcript"))),
            }
        }
        BeginReply::Begun(begun) => {
            seen.opened = true;
            accept_begun(transcript, leaf, &begun)?;
            let e = begun.e;
            let c = find(tree.pubkey(), e, &begun.m, &begun.r0, 0).ok_or_else(|| {
                Error::Bad("no counter below 2^21 at this leaf: this message can't be signed there; the next other duty replaces the entry".into())
            })?;
            (e, begun.m, finish(client, tree, transcript, key, kind, body, &begun, c)?)
        }
    };
    let signed = checked(tree, kind, body, e, &m, sig)?;
    transcript.record_sig(e, &m, &signed.signature)?;
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `ready` can't see: a line from outside after it, before our own. The append refuses it, and for good.
    #[test]
    fn an_append_refuses_a_line_that_came_after_ready() {
        let dir = std::env::temp_dir().join(format!("solo-host-append-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let line = |e: u32| Line { sig: None, e, m: [e as u8; 40] };
        let mut t = Transcript::open(&dir).unwrap();
        t.record_msg(1, &[1; 40]).unwrap();
        assert!(!t.doubt);
        t.ready().unwrap();
        let theirs = format!("{}\n", line(8).text());
        OpenOptions::new().append(true).open(&t.path).unwrap().write_all(theirs.as_bytes()).unwrap();
        assert!(t.append(&line(7)).unwrap_err().to_string().contains("changed from outside"));
        assert!(t.record_msg(9, &[9; 40]).unwrap_err().to_string().contains("changed from outside"));
        let text = fs::read_to_string(&t.path).unwrap();
        assert_eq!(text, format!("{}\n{theirs}", line(1).text()), "nothing of ours was added");
        drop(t);
        let mut again = Transcript::open(&dir).unwrap();
        again.ready().unwrap();
        assert_eq!(again.message_at(8), Some([8; 40]));
        // The same length at another time is a change too.
        fs::File::open(&again.path).unwrap().set_modified(std::time::UNIX_EPOCH).unwrap();
        assert!(again.append(&line(7)).unwrap_err().to_string().contains("changed from outside"));
        drop(again);
        // In doubt the file is read again, and must still hold what memory knows.
        let mut third = Transcript::open(&dir).unwrap();
        third.ready().unwrap();
        third.doubt = true;
        third.ready().unwrap();
        fs::write(&third.path, theirs).unwrap();
        third.doubt = true;
        assert!(third.ready().unwrap_err().to_string().contains("changed from outside"));
        drop(third);
        // A conflict it knew of stays one, though the file now shows only the first message.
        let other = Line { sig: None, e: 1, m: [2; 40] };
        fs::write(dir.join(testkey::TRANSCRIPT), format!("{}\n{}\n", line(1).text(), other.text())).unwrap();
        let mut fourth = Transcript::open(&dir).unwrap();
        fourth.ready().unwrap();
        fs::write(&fourth.path, format!("{}\n", line(1).text())).unwrap();
        fourth.doubt = true;
        assert!(fourth.ready().unwrap_err().to_string().contains("changed from outside"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
