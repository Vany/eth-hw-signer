//! Admin acts (§6.6): `INFO` for the header's board id, `NONCE`, then `ADMIN` with an empty authorization, as the test
//! image's checker takes one. The sequences of `keys`, `recover`, `release`, `raise` and `extend` are here, so that
//! the tests reach them.
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use solo_api::records::{ForkEntry, Marks, Schedule};
use solo_api::wire::{self, Act, Admin, Fee, KeyEntry, KeyStatus, Writer, FORK_LEN, MAX_PAYLOAD};
use solo_api::{KeyId, K_MAX, PublicKey, Refusal};

use crate::link::{self, Client, Port};
use crate::unhex;

#[derive(Debug)]
pub enum Error {
    Link(link::Error),
    Tree(crate::testkey::Error),
    Bad(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Link(e) => write!(f, "{e}"),
            Error::Tree(e) => write!(f, "{e}"),
            Error::Bad(m) => write!(f, "{m}"),
        }
    }
}

impl From<link::Error> for Error {
    fn from(e: link::Error) -> Self {
        Error::Link(e)
    }
}

impl From<crate::testkey::Error> for Error {
    fn from(e: crate::testkey::Error) -> Self {
        Error::Tree(e)
    }
}

/// The one admin of the test network: `provision` names it, and `wipe` names it again as the next admin, so after a
/// wipe the board takes only the admin that was named.
pub fn admin_hash() -> [u8; 32] {
    let mut out = [0u8; 32];
    keccak256::shake256(&[b"solo TEST admin"], &mut out);
    out
}

/// A `name=value` line of `INFO`.
pub fn info_value<'a>(info: &'a str, name: &str) -> Option<&'a str> {
    info.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
}

fn info<P: Port>(client: &mut Client<P>) -> Result<String, Error> {
    let bytes = client.call(wire::INFO, &[])?;
    String::from_utf8(bytes).map_err(|_| Error::Bad("INFO isn't text".into()))
}

/// The board id the board prints; all zero before provisioning.
pub fn board_id(info: &str) -> Result<[u8; 32], Error> {
    unhex(info_value(info, "board_id").unwrap_or(""))
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| Error::Bad("INFO's board_id= isn't 64 hex digits".into()))
}

/// The `ADMIN` payload: the header, the act, and nothing after it as the authorization.
pub fn payload(nonce: &[u8; 32], board_id: &[u8; 32], signed_at: u64, act: &Act) -> Result<Vec<u8>, Error> {
    let mut buf = [0u8; MAX_PAYLOAD];
    let mut w = Writer::new(&mut buf);
    Admin::write_signed(nonce, board_id, signed_at, act, &mut w).ok_or_else(|| Error::Bad("the act doesn't fit a frame".into()))?;
    let n = w.len;
    Ok(buf[..n].to_vec())
}

/// The computer's clock, unix seconds.
pub fn signed_at() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A fee recipient as the command line names it (§7.1): 40 hex digits, `0x` allowed before them, upper and lower
/// case the same. The checksum form isn't checked: a command that takes one prints it back to be checked by eye.
/// Anything else is an error that repeats the word.
pub fn fee_address(word: &str) -> Result<[u8; 20], Error> {
    // The conversion to 20 bytes is the length check.
    unhex(word.strip_prefix("0x").unwrap_or(word))
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| Error::Bad(format!("{word} isn't a fee recipient: 40 hex digits, 0x allowed before them")))
}

/// An address as the commands print it: `0x`, then 40 lower-case hex digits.
pub fn address_text(address: &[u8; 20]) -> String {
    format!("0x{}", crate::hex(address))
}

/// `KEY_STATUS` of one key.
pub fn key_status<P: Port>(client: &mut Client<P>, key: KeyId) -> Result<KeyStatus, Error> {
    KeyStatus::read(&client.call(wire::KEY_STATUS, &[key])?).ok_or_else(|| Error::Bad("KEY_STATUS reply doesn't parse".into()))
}

/// `set-fee` (§7.1): the key's `s_in` from `KEY_STATUS`, then the act, then `KEY_STATUS` again. Gives the fee as the
/// board shows it after the act; an error if its address isn't the one sent.
pub fn set_fee<P: Port>(client: &mut Client<P>, key: KeyId, address: [u8; 20]) -> Result<Fee, Error> {
    let act = Act::SetFee { key, s_in: key_status(client, key)?.s_in, address };
    send(client, &act)?;
    let shown = key_status(client, key)?.fee;
    match shown {
        Some(fee) if fee.address == address => Ok(fee),
        Some(fee) => Err(Error::Bad(format!("the board shows fee recipient {} after the act, not {} sent: set-fee didn't take", address_text(&fee.address), address_text(&address)))),
        None => Err(Error::Bad(format!("the board shows no fee recipient after the act, not {} sent: set-fee didn't take", address_text(&address)))),
    }
}

fn admin<P: Port>(client: &mut Client<P>, info: &str, act: &Act) -> Result<(), Error> {
    let nonce: [u8; 32] = client.call(wire::NONCE, &[])?.try_into().map_err(|_| Error::Bad("NONCE isn't 32 bytes".into()))?;
    client.call(wire::ADMIN, &payload(&nonce, &board_id(info)?, signed_at(), act)?)?;
    Ok(())
}

/// One admin act: `NONCE`, then `ADMIN`.
pub fn send<P: Port>(client: &mut Client<P>, act: &Act) -> Result<(), Error> {
    let info = info(client)?;
    admin(client, &info, act)
}

/// The first provisioning of a board (§6.6): the act's board id is SHAKE256 of the serial `INFO` prints; the header's
/// is the all-zero id the board has before.
pub fn provision<P: Port>(client: &mut Client<P>, genesis: ForkEntry) -> Result<[u8; 32], Error> {
    let info = info(client)?;
    let serial = info_value(&info, "serial").ok_or_else(|| Error::Bad("INFO has no serial= line".into()))?;
    let mut board_id = [0u8; 32];
    keccak256::shake256(&[serial.as_bytes()], &mut board_id);
    let act = Act::Provision { board_id, admin_hash: admin_hash(), genesis };
    admin(client, &info, &act)?;
    Ok(board_id)
}

pub fn wipe_act() -> Act {
    Act::Wipe { next_admin: admin_hash() }
}

/// A new ceiling for one key, whose `s_in` is `KEY_STATUS`'s; `None` if no board has such a slot.
pub fn extend_act(key: KeyId, s_in: u64, epoch: u64) -> Option<Act> {
    let mut entries = [None; K_MAX];
    *entries.get_mut(usize::from(key))? = Some(wire::Extension { s_in, epoch });
    Some(Act::Extend { entries })
}

/// `extend`: the key's `s_in` from `KEY_STATUS`, then the act with that `s_in`.
pub fn extend<P: Port>(client: &mut Client<P>, key: KeyId, epoch: u64) -> Result<(), Error> {
    let s_in = key_status(client, key)?.s_in;
    let act = extend_act(key, s_in, epoch).ok_or_else(|| Error::Bad(format!("--key {key}: a board has no such slot")))?;
    send(client, &act)
}

/// What a tombstone's `pubkey_hash` names: SHAKE256 of `P | root`, the first 32 bytes.
pub fn pubkey_hash(pk: &PublicKey) -> [u8; 32] {
    let mut hash = [0u8; 32];
    keccak256::shake256(&[&pk.p, &pk.root], &mut hash);
    hash
}

/// A phase as `KEY_STATUS` counts it, in words.
pub fn phase_text(phase: u8) -> &'static str {
    ["active", "cold", "frozen anomaly", "frozen damage", "retired"].get(usize::from(phase)).copied().unwrap_or("unknown")
}

/// The marks as `status` and `recover` print them.
pub fn marks_lines(m: &Marks) -> Vec<String> {
    [
        format!("block slot next {}", m.block_slot_next),
        format!("attestation target next {}", m.att_target_next),
        format!("attestation source at least {}", m.att_source_min),
        format!("preferences slot next {}", m.prefs_slot_next),
        format!("payload attestation slot next {}", m.ptc_slot_next),
    ]
    .to_vec()
}

/// What `KEYS` says, owned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keys {
    pub schedule: Schedule,
    pub schedule_hash: [u8; 32],
    pub entries: Vec<KeyEntry>,
}

/// `KEYS` (§5.1): the board's schedule with its hash, then its tombstones. The hash is computed here over the entries
/// as they came: one that differs from the board's is an error, as its schedule can't be trusted then.
pub fn keys<P: Port>(client: &mut Client<P>) -> Result<Keys, Error> {
    let bytes = client.call(wire::KEYS, &[])?;
    let reply = wire::Keys::read(&bytes).ok_or_else(|| Error::Bad("KEYS reply doesn't parse".into()))?;
    let mut written = Vec::new();
    reply.schedule.entries.iter().flatten().for_each(|e| {
        let mut bytes = [0u8; FORK_LEN];
        let len = {
            let mut w = Writer::new(&mut bytes);
            wire::write_fork(e, &mut w);
            w.len
        };
        written.extend_from_slice(&bytes[..len]);
    });
    let mut hash = [0u8; 32];
    keccak256::shake256(&[&written], &mut hash);
    if hash != reply.schedule_hash {
        let error = format!("the board prints the schedule hash {}, but the hash of the entries it sent is {}: its schedule can't be trusted", crate::hex(&reply.schedule_hash), crate::hex(&hash));
        return Err(Error::Bad(error));
    }
    Ok(Keys { schedule: reply.schedule, schedule_hash: hash, entries: reply.iter().collect() })
}

/// The lines of `keys`: each fork entry, the schedule's hash, then one line per tombstone.
pub fn keys_lines(k: &Keys) -> Vec<String> {
    let mut lines: Vec<String> = k
        .schedule
        .entries
        .iter()
        .flatten()
        .enumerate()
        .map(|(i, e)| format!("fork {}: epoch {}, version {}, slot {} ms, {} slots per epoch{}", i, e.epoch, crate::hex(&e.version), e.slot_ms, e.slots_per_epoch, if e.pq { ", pq" } else { "" }))
        .collect();
    lines.push(format!("schedule hash {}", crate::hex(&k.schedule_hash)));
    lines.extend(k.entries.iter().map(|e| {
        let held = match (e.slot, e.phase) {
            (Some(slot), Some(phase)) => format!("slot {slot}, {}", phase_text(phase)),
            _ => "not held here".to_string(),
        };
        format!("key {}: s_in {}, {held}", crate::hex(&e.pubkey_hash), e.s_in)
    }));
    lines
}

/// What holds from the moment a board has taken a `Recover`: it stands in every answer that comes after that or may.
const AFTER_RECOVER: &str = "from now on never extend this key on another board; to go back to one, raise it there first, to one above the highest ceiling ever given";

/// `recover` (§10.2): the key's `s_in` from `KEY_STATUS`, then the act, then `KEY_STATUS` again. With an address, the
/// board must show it afterwards; one it set later stays, and the error says so: the key is recovered all the same.
/// The lines show the new `s_in` and the marks as `KEY_STATUS` shows them afterwards.
pub fn recover<P: Port>(client: &mut Client<P>, key: KeyId, c_max: u64, address: Option<[u8; 20]>) -> Result<Vec<String>, Error> {
    let (source, target) = match (c_max.checked_add(1), c_max.checked_add(2)) {
        (Some(source), Some(target)) => (source, target),
        _ => return Err(Error::Bad(format!("--c-max {c_max}: c_max + 2 doesn't fit 64 bits"))),
    };
    let s_in = key_status(client, key)?.s_in;
    // The time is read before the act is sent, so that it is never later than the order's own signing time.
    let fee = address.map(|address| Fee { address, at: signed_at() });
    send(client, &Act::Recover { key, s_in, c_max, fee }).map_err(|e| match e {
        // Refused before any commit: nothing has changed.
        Error::Link(link::Error::Refused(r)) if !matches!(r, Refusal::CommitFailed | Refusal::BoardFrozen) => e,
        // The commit may stand all the same (after a counter fault too: a reset shows it), or its answer be lost.
        _ => Error::Bad(format!("{e}; the board may have taken the recover: reset it (solo-host reset, or the reset button if the port is gone; no unplugging, which freezes a board without a coin cell) and look with status; if the key is active, {AFTER_RECOVER}")),
    })?;
    let after = key_status(client, key).map_err(|e| Error::Bad(format!("the board took the recover, but its status didn't come: {e}; the key is recovered, look with status; {AFTER_RECOVER}")))?;
    if let Some(address) = address {
        if after.fee.map(|fee| fee.address) != Some(address) {
            let shown = after.fee.map_or_else(|| "no fee recipient".to_string(), |fee| format!("fee recipient {}", address_text(&fee.address)));
            let error = format!("the board shows {shown} after the act, not {} sent: the key is recovered, the address was not taken; {AFTER_RECOVER}", address_text(&address));
            return Err(Error::Bad(error));
        }
    }
    let mut lines = vec![format!("key {key} recovered: s_in {}", after.s_in)];
    lines.extend(marks_lines(&after.marks));
    lines.push(format!("it signs nothing until extend gives it a ceiling of at least {source}; attestations need {target}"));
    lines.push(AFTER_RECOVER.to_string());
    Ok(lines)
}

/// `release` (§6.2): the key's `s_in` from `KEYS`. A hash the board doesn't know, or one that is in no slot, is an
/// error before any act.
pub fn release<P: Port>(client: &mut Client<P>, pubkey_hash: [u8; 32]) -> Result<Vec<String>, Error> {
    let found = keys(client)?
        .entries
        .into_iter()
        .find(|e| e.pubkey_hash == pubkey_hash)
        .ok_or_else(|| Error::Bad(format!("the board doesn't know the public key {}", crate::hex(&pubkey_hash))))?;
    let slot = found.slot.ok_or_else(|| Error::Bad(format!("the board holds the public key {} in no slot: it was released already", crate::hex(&pubkey_hash))))?;
    send(client, &Act::Release { pubkey_hash, s_in: found.s_in })?;
    Ok(vec![format!("the key in slot {slot} is released"), "the board will not take this public key again in this version".to_string()])
}

/// `raise` (§10.1): the key's `s_in` from `KEY_STATUS`, then the act.
pub fn raise<P: Port>(client: &mut Client<P>, key: KeyId, epoch: u64) -> Result<Vec<String>, Error> {
    let s_in = key_status(client, key)?.s_in;
    send(client, &Act::Raise { key, s_in, epoch })?;
    Ok(vec![format!("the marks of key {key} are raised to epoch {epoch}"), "from now on extend this key only on this board, never on another".to_string()])
}
