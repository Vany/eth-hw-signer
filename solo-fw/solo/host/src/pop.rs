//! `pop` and `pop-check`: the registration request. Everything but the signature comes from the key directory and
//! the arguments, never from the board's replies.
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::thread;
use std::time::Duration;

use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};
use solo_api::seams::Duties;
use solo_api::wire::{self, Act, KeyStatus, WORKING, SIGNED};
use solo_api::{KeyId, Message, OCCASIONAL_COUNT, Q, SIG_LEN, SLICE};
use solo_duty::IzarDuties;

use crate::link::{self, Client, Port};
use crate::sign::{self, Transcript};
use crate::testkey::{self, Tree};
use crate::unhex;

/// 2394 bytes: `bls 48 | P 20 | root 20 | vrf_root 40 | threshold 2 | signature 2264`.
pub const REQUEST_LEN: usize = 48 + 20 + 20 + 40 + 2 + SIG_LEN;

#[derive(Debug)]
pub enum Error {
    Link(link::Error),
    Tree(testkey::Error),
    Sign(sign::Error),
    Admin(crate::admin::Error),
    Bad(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Link(e) => write!(f, "{e}"),
            Error::Tree(e) => write!(f, "{e}"),
            Error::Sign(e) => write!(f, "{e}"),
            Error::Admin(e) => write!(f, "{e}"),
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
impl From<sign::Error> for Error {
    fn from(e: sign::Error) -> Self {
        Error::Sign(e)
    }
}
impl From<crate::admin::Error> for Error {
    fn from(e: crate::admin::Error) -> Self {
        Error::Admin(e)
    }
}

/// `--bls`: 48 bytes of hex.
pub fn bls_of(text: &str) -> Result<[u8; 48], Error> {
    unhex(text.strip_prefix("0x").unwrap_or(text))
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::Bad(format!("--bls {text} isn't 48 bytes of hex")))
}

/// `--threshold`: 32 to 8192, no default.
pub fn threshold_of(n: u16) -> Result<u16, Error> {
    (32..=8192).contains(&n).then_some(n).ok_or_else(|| Error::Bad(format!("--threshold {n} isn't 32 to 8192")))
}

fn message(chain_id: u64, bls: &[u8; 48], tree: &Tree) -> Message {
    IzarDuties.pop_message(chain_id, bls, tree.pubkey())
}

fn history(status: &KeyStatus) -> &[u32] {
    &status.occasional[..usize::from(status.occasional_len)]
}

fn pk_of(tree: &Tree) -> LeanXmssPublicKey {
    LeanXmssPublicKey::from_bytes(&testkey::pubkey_bytes(tree.pubkey()))
}

fn verifies(tree: &Tree, m: &Message, sig: &[u8; SIG_LEN]) -> bool {
    let e = u32::from_be_bytes(sig[..4].try_into().expect("4 bytes"));
    e < OCCASIONAL_COUNT && lean_xmss::verify(&pk_of(tree), m, &LeanXmssSignature::from_bytes(sig))
}

/// The request against the directory and the arguments. A difference names the field.
pub fn check(file: &[u8], tree: &Tree, chain_id: u64, bls: &[u8; 48], threshold: u16) -> Result<(), Error> {
    if file.len() != REQUEST_LEN {
        return Err(Error::Bad(format!("the file is {} bytes, not {REQUEST_LEN}", file.len())));
    }
    let named = |ok: bool, field: &str| if ok { Ok(()) } else { Err(Error::Bad(format!("the {field} isn't the one given"))) };
    named(file[..48] == bls[..], "BLS pubkey")?;
    named(file[48..68] == tree.pubkey().p, "P")?;
    named(file[68..88] == tree.pubkey().root, "root")?;
    named(&file[88..128] == tree.vrf_root(), "VRF root")?;
    named(file[128..130] == threshold.to_be_bytes(), "threshold")?;
    if file[48..80] == [0; 32] {
        return Err(Error::Bad("the first 32 bytes of the pubkey part are all zero".into()));
    }
    let sig: [u8; SIG_LEN] = file[130..].try_into().expect("2264 bytes");
    let m = message(chain_id, bls, tree);
    if !verifies(tree, &m, &sig) {
        return Err(Error::Bad("the proof doesn't verify for the M made from the arguments".into()));
    }
    Ok(())
}

fn request(tree: &Tree, bls: &[u8; 48], threshold: u16, sig: &[u8; SIG_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(REQUEST_LEN);
    out.extend_from_slice(bls);
    out.extend_from_slice(&tree.pubkey().p);
    out.extend_from_slice(&tree.pubkey().root);
    out.extend_from_slice(tree.vrf_root());
    out.extend_from_slice(&threshold.to_be_bytes());
    out.extend_from_slice(sig);
    out
}

/// One `POP`, retrying `Busy` after 600 ms. Each answer, `Busy` included, takes one from `left`.
fn pop_answer<P: Port>(client: &mut Client<P>, key: KeyId, left: &mut u32) -> Result<Vec<u8>, Error> {
    loop {
        if *left == 0 {
            return Err(Error::Bad("POP never signed".into()));
        }
        *left -= 1;
        match client.call(wire::POP, &[key]) {
            Ok(reply) => return Ok(reply),
            Err(link::Error::Refused(solo_api::Refusal::Busy)) => thread::sleep(Duration::from_millis(600)),
            Err(e) => return Err(e.into()),
        }
    }
}

fn take_sig(tree: &Tree, m: &Message, reply: &[u8]) -> Result<Option<[u8; SIG_LEN]>, Error> {
    match reply.first().copied() {
        Some(SIGNED) if reply.len() == 1 + SIG_LEN => {
            let sig: [u8; SIG_LEN] = reply[1..].try_into().expect("2264 bytes");
            if verifies(tree, m, &sig) {
                Ok(Some(sig))
            } else {
                Err(Error::Bad("the signature doesn't verify for this M".into()))
            }
        }
        Some(WORKING) if reply.len() == 45 => Ok(None),
        _ => Err(Error::Bad("POP answered neither WORKING nor a signature".into())),
    }
}

fn spent(status: &KeyStatus) -> Error {
    let left = 4u8.saturating_sub(status.occasional_len);
    Error::Bad(format!("the board no longer has this search: this try is spent, {left} left"))
}

fn spent_refusal(r: solo_api::Refusal) -> bool {
    matches!(r, solo_api::Refusal::NoOpenEntry | solo_api::Refusal::SelfCheckFailed)
}

fn until_signed<P: Port>(client: &mut Client<P>, tree: &Tree, key: KeyId, m: &Message) -> Result<[u8; SIG_LEN], Error> {
    let mut left = Q / SLICE + 1;
    while left > 0 {
        let reply = match pop_answer(client, key, &mut left) {
            Ok(reply) => reply,
            Err(Error::Link(link::Error::Refused(r))) if spent_refusal(r) => {
                let status = sign::key_status(client, tree, key)?;
                return Err(spent(&status));
            }
            Err(e) => return Err(e),
        };
        if reply.first() == Some(&WORKING) && reply.len() == 45 && reply[5..] != m[..] {
            return Err(Error::Bad("WORKING names another M".into()));
        }
        if let Some(sig) = take_sig(tree, m, &reply)? {
            return Ok(sig);
        }
    }
    Err(Error::Bad("POP never signed".into()))
}

/// What a person does after an error that comes with the proof already made.
const AGAIN: &str = "fix that, then send the same command again, and until then nothing else to this board and no reset: it holds the proof in RAM only";

/// A new file with the whole request, or none: part of one is worth nothing, and the same command wouldn't run over it.
pub fn write_request(out: &Path, bytes: &[u8]) -> Result<(), Error> {
    let failed = |e: std::io::Error| Error::Bad(format!("{}: {e}; not written: {AGAIN}", out.display()));
    let mut file = OpenOptions::new().write(true).create_new(true).open(out).map_err(failed)?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| match fs::remove_file(out) {
        Ok(()) => failed(e),
        Err(left) => Error::Bad(format!("{}: {e}; an incomplete file stays ({left}): delete it, {AGAIN}", out.display())),
    })
}

/// `solo-host pop`: KEY_STATUS, M, POP or the order, the signature, the request file.
pub fn pop<P: Port>(
    client: &mut Client<P>,
    tree: &Tree,
    key: KeyId,
    chain_id: u64,
    bls: [u8; 48],
    threshold: u16,
    out: &Path,
) -> Result<Vec<u8>, Error> {
    let mut transcript = Transcript::open(tree.dir())?;
    let status = sign::key_status(client, tree, key)?;
    let m = message(chain_id, &bls, tree);
    let first = {
        let mut left = Q / SLICE + 1;
        pop_answer(client, key, &mut left)
    };
    let mut sig = match first {
        Ok(reply) if reply.first() == Some(&WORKING) && reply.len() == 45 && reply[5..] == m[..] => {
            Some(until_signed(client, tree, key, &m)?)
        }
        Ok(reply) => match take_sig(tree, &m, &reply) {
            Ok(sig) => sig,
            // A finished proof for another message: not ours, go on with the order.
            Err(_) if reply.first() == Some(&SIGNED) && reply.len() == 1 + SIG_LEN => None,
            Err(e) => return Err(e),
        },
        Err(Error::Link(link::Error::Refused(solo_api::Refusal::NoOpenEntry))) => None,
        Err(Error::Link(link::Error::Refused(r))) if spent_refusal(r) => {
            let status = sign::key_status(client, tree, key)?;
            return Err(spent(&status));
        }
        Err(e) => return Err(e),
    };
    if sig.is_none() {
        sig = Some(order_and_sign(client, tree, key, &status, &m, &mut transcript, (chain_id, bls))?);
    }
    let sig = sig.expect("a signature");
    let e = u32::from_be_bytes(sig[..4].try_into().expect("4 bytes"));
    transcript.record_sig(e, &m, &sig).map_err(|err| match err {
        sign::Error::Bad(text) => Error::Bad(format!("{text}; {AGAIN}")),
        other => other.into(),
    })?;
    let bytes = request(tree, &bls, threshold, &sig);
    check(&bytes, tree, chain_id, &bls, threshold)?;
    write_request(out, &bytes)?;
    Ok(bytes)
}

fn order_and_sign<P: Port>(
    client: &mut Client<P>,
    tree: &Tree,
    key: KeyId,
    status: &KeyStatus,
    m: &Message,
    transcript: &mut Transcript,
    (chain_id, bls): (u64, [u8; 48]),
) -> Result<[u8; SIG_LEN], Error> {
    let e = IzarDuties.occasional_leaf(m, history(status)).ok_or_else(|| Error::Bad("no occasional leaf left".into()))?;
    let (leaf, path) = tree.path(e)?;
    transcript.record_msg(e, m)?;
    let act = Act::Pop { key, s_in: status.s_in, chain_id, bls, leaf, path };
    match crate::admin::send(client, &act) {
        Ok(()) => {}
        Err(crate::admin::Error::Link(link::Error::Refused(r))) if spent_refusal(r) => {
            let status = sign::key_status(client, tree, key)?;
            return Err(spent(&status));
        }
        Err(e) => return Err(e.into()),
    }
    until_signed(client, tree, key, m)
}

/// `solo-host pop-check`: the file against the directory and the arguments; no port.
pub fn pop_check(file: &Path, tree: &Tree, chain_id: u64, bls: [u8; 48], threshold: u16) -> Result<(), Error> {
    let bytes = fs::read(file).map_err(|e| Error::Bad(format!("{}: {e}", file.display())))?;
    check(&bytes, tree, chain_id, &bls, threshold)
}
