//! Duty bodies (§5.1, §7.1, §8): SSZ, integers little endian. A root not given is SHAKE256 of the kind byte and the
//! duty's numbers, never of port, key or directory: the same duty asked again is the same message.
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

use solo_api::records::Schedule;
use solo_api::seams::DutyKind;
use solo_api::wire::{ATTESTATION_BODY, BLOCK_BODY, ENVELOPE_BODY, PAYLOAD_ATTESTATION_BODY, PREFERENCES_BODY};

use crate::link::{Client, Port};
use crate::sign;
use crate::testkey::Tree;

/// The 112 header bytes of the block signed last, in the key's directory.
pub const LAST_BLOCK: &str = "last-block.bin";

/// The block body's root fields after parent root and old mix, in their order.
const BLOCK_FIELDS: [&str; 6] = [
    "graffiti",
    "proposer_slashings",
    "attester_slashings",
    "attestations",
    "signed_execution_payload_bid",
    "parent_execution_requests",
];

/// The duty's root when none is given: SHAKE256 of the kind byte and its numbers, 8 bytes little endian each.
pub fn duty_root(kind: u8, numbers: &[u64]) -> [u8; 32] {
    let mut input = vec![kind];
    for n in numbers {
        input.extend_from_slice(&n.to_le_bytes());
    }
    let mut out = [0u8; 32];
    keccak256::shake256(&[&input], &mut out);
    out
}

/// A root of a body that isn't the given one: SHAKE256(root | field name).
pub fn field_root(root: &[u8; 32], name: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    keccak256::shake256(&[root, name.as_bytes()], &mut out);
    out
}

/// The attestation duty's root: kind 0, source epoch and target epoch.
pub fn attestation_root(source: u64, target: u64) -> [u8; 32] {
    duty_root(DutyKind::Attestation as u8, &[source, target])
}

/// A slot duty's root: its kind byte and the slot.
pub fn slot_root(kind: u8, slot: u64) -> [u8; 32] {
    duty_root(kind, &[slot])
}

/// Attestation: slot 8, index 8 = 0, beacon_block_root 32, source epoch 8, source root 32, target epoch 8, target
/// root 32.
pub fn attestation_body(slot: u64, source: u64, target: u64, root: &[u8; 32]) -> [u8; ATTESTATION_BODY] {
    let mut out = [0u8; ATTESTATION_BODY];
    out[..8].copy_from_slice(&slot.to_le_bytes());
    out[16..48].copy_from_slice(root);
    out[48..56].copy_from_slice(&source.to_le_bytes());
    out[56..88].copy_from_slice(&field_root(root, "source_root"));
    out[88..96].copy_from_slice(&target.to_le_bytes());
    out[96..128].copy_from_slice(&field_root(root, "target_root"));
    out
}

/// Names of the 25 nodes, in §8's order.
const BLOCK_NODES: [&str; 25] = [
    "mix0", "mix1", "mix2", "mix3", "mix4", "mix5", "mix6", "mix7", "mix8", "mix9", "mix10", "mix11", "mix12", "mix13",
    "mix14", "mix15", "mixes0", "mixes1", "mixes2", "mixes3", "header0", "header1", "genesis_time", "rest", "mask",
];

/// A made-up block. `wire::BLOCK_BODY`'s layout: slot 8, proposer index 8 = 0, parent root and the six field roots
/// from `root`, old mix, the 22 upper siblings from `vrf.bin`, then 25 nodes.
pub fn block_body(slot: u64, root: &[u8; 32], old_mix: &[u8; 32], nodes: &[[u8; 32]; 25], upper: &[lean_vrf::VrfValue; 22]) -> [u8; BLOCK_BODY] {
    let mut out = [0u8; BLOCK_BODY];
    out[..8].copy_from_slice(&slot.to_le_bytes());
    out[16..48].copy_from_slice(&field_root(root, "parent_root"));
    out[48..80].copy_from_slice(old_mix);
    for (k, name) in BLOCK_FIELDS.iter().enumerate() {
        out[80 + 32 * k..112 + 32 * k].copy_from_slice(&field_root(root, name));
    }
    for (k, value) in upper.iter().enumerate() {
        out[272 + 40 * k..312 + 40 * k].copy_from_slice(value);
    }
    for (k, n) in nodes.iter().enumerate() {
        out[1152 + 32 * k..1184 + 32 * k].copy_from_slice(n);
    }
    out
}

/// Old mix and 25 nodes made from `root`: the old mix is `field_root(root, "old_mix")`, not `root` itself.
pub fn made_up_mix_and_nodes(root: &[u8; 32]) -> ([u8; 32], [[u8; 32]; 25]) {
    (field_root(root, "old_mix"), BLOCK_NODES.map(|name| field_root(root, name)))
}

/// Proposer preferences: dependent_root 32, proposal_slot 8, validator_index 8 = 0, fee_recipient 20 = the caller's,
/// target_gas_limit 8 = 60 000 000.
pub fn preferences_body(slot: u64, root: &[u8; 32], fee_recipient: &[u8; 20]) -> [u8; PREFERENCES_BODY] {
    let mut out = [0u8; PREFERENCES_BODY];
    out[..32].copy_from_slice(&field_root(root, "dependent_root"));
    out[32..40].copy_from_slice(&slot.to_le_bytes());
    out[48..68].copy_from_slice(fee_recipient);
    out[68..76].copy_from_slice(&60_000_000u64.to_le_bytes());
    out
}

/// The fee recipient a preference of `key` pays (§7.1): the one given, even if the board has another or none, so
/// that a person sees the refusal; else the one `KEY_STATUS` shows. With none shown, the error names `set-fee`, and
/// no `BEGIN` was sent.
pub fn prefs_address<P: Port>(client: &mut Client<P>, tree: &Tree, key: solo_api::KeyId, given: Option<[u8; 20]>) -> Result<[u8; 20], sign::Error> {
    match given {
        Some(address) => Ok(address),
        None => sign::key_status(client, tree, key)?.fee.map(|fee| fee.address).ok_or_else(|| {
            sign::Error::Bad(format!("key {key} has no fee recipient: the board refuses its proposer preferences and payload envelopes until set-fee --key {key} --fee ADDRESS"))
        }),
    }
}

/// Payload attestation: beacon_block_root 32, slot 8, payload_present 1 = 1, blob_data_available 1 = 1.
pub fn payload_attestation_body(slot: u64, root: &[u8; 32]) -> [u8; PAYLOAD_ATTESTATION_BODY] {
    let mut out = [0u8; PAYLOAD_ATTESTATION_BODY];
    out[..32].copy_from_slice(root);
    out[32..40].copy_from_slice(&slot.to_le_bytes());
    out[40] = 1;
    out[41] = 1;
    out
}

/// The four payload nodes, bottom up, and the execution requests root, each from `root` as the other duties' fields.
const ENVELOPE_FIELDS: [&str; 5] = ["payload_state_root", "payload_receipts", "payload_rest", "parent_hash", "execution_requests"];

/// Envelope: header 112, fee 20, four nodes, execution requests root.
pub fn envelope_body(header: &[u8; 112], fee_recipient: &[u8; 20], root: &[u8; 32]) -> [u8; ENVELOPE_BODY] {
    let mut out = [0u8; ENVELOPE_BODY];
    out[..112].copy_from_slice(header);
    out[112..132].copy_from_slice(fee_recipient);
    for (k, name) in ENVELOPE_FIELDS.iter().enumerate() {
        out[132 + 32 * k..164 + 32 * k].copy_from_slice(&field_root(root, name));
    }
    out
}

/// Writes `last-block.bin`: temporary name, sync, rename, then the directory.
pub fn write_last_block(dir: &Path, header: &[u8; 112]) -> Result<(), String> {
    let tmp = dir.join("last-block.bin.tmp");
    let dest = dir.join(LAST_BLOCK);
    let mut file = OpenOptions::new().write(true).create(true).truncate(true).open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    file.write_all(header).map_err(|e| format!("{}: {e}", tmp.display()))?;
    file.sync_all().map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, &dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    File::open(dir).and_then(|d| d.sync_all()).map_err(|e| format!("{}: {e}", dir.display()))
}

/// Reads `last-block.bin`. Missing: sign a block first.
pub fn read_last_block(dir: &Path) -> Result<[u8; 112], String> {
    let path = dir.join(LAST_BLOCK);
    let bytes = fs::read(&path).map_err(|_| format!("{} is missing: sign a block first", path.display()))?;
    bytes.try_into().map_err(|_| format!("{} isn't 112 bytes", path.display()))
}

/// The 112-byte header of a signed block, from the public function of `solo-duty`.
pub fn block_header(body: &[u8], reveal: &solo_api::VrfProof, epoch: u64) -> Result<[u8; 112], String> {
    solo_duty::block_header(body, reveal, epoch).ok_or_else(|| "the block body or its reveal doesn't give a header".into())
}

/// The epoch of `slot` under the board's schedule.
pub fn slot_epoch<P: Port>(client: &mut Client<P>, slot: u64) -> Result<u64, String> {
    let keys = crate::admin::keys(client).map_err(|e| e.to_string())?;
    solo_duty::epoch_of(&keys.schedule, slot).map_err(|_| "the slot's epoch doesn't fit the board's schedule".into())
}

/// Folds the request's header, body roots, old mix and nodes with an all-zero reveal, at the epoch of the body's
/// slot under `schedule`, and compares with `state_root` (§8). `true` doesn't show that this root is the right one,
/// that the 22 VRF siblings are right, or that the board will accept the slot. A body of another length is an `Err`.
pub fn zero_reveal_matches(body: &[u8], schedule: &Schedule, state_root: &[u8; 32]) -> Result<bool, String> {
    if body.len() != BLOCK_BODY {
        return Err("the block body isn't 1952 bytes".into());
    }
    let slot = u64::from_le_bytes(body[..8].try_into().expect("8 bytes"));
    let epoch = solo_duty::epoch_of(schedule, slot).map_err(|_| "the slot's epoch doesn't fit the schedule".to_string())?;
    let zero = [[0u8; 40]; 33];
    Ok(solo_duty::block_header(body, &zero, epoch).is_some_and(|header| header[48..80] == *state_root))
}

/// Asks for the slot's epoch, signs a block, then writes `last-block.bin`. The second part is the write's own
/// outcome. If the epoch can't be had, nothing is signed and the error says so. The header isn't compared with the
/// signed message, because the board doesn't tell the key's network; a caller that knows the network must compare
/// it (§8).
pub fn sign_block<P: Port>(client: &mut Client<P>, tree: &Tree, key: solo_api::KeyId, body: &[u8]) -> Result<(sign::Signed, Result<(), String>), sign::Error> {
    let slot = body.get(..8).and_then(|b| <[u8; 8]>::try_from(b).ok()).map(u64::from_le_bytes).ok_or_else(|| sign::Error::Bad("the block body is short".into()))?;
    let epoch = slot_epoch(client, slot).map_err(|why| sign::Error::Bad(format!("the slot's epoch couldn't be had, so nothing was signed: {why}")))?;
    let signed = sign::sign(client, tree, key, DutyKind::Block as u8, body)?;
    let written = match signed.reveal.as_ref() {
        Some(reveal) => block_header(body, reveal, epoch).and_then(|header| write_last_block(tree.dir(), &header)),
        None => Err("a block's signature without its reveal".into()),
    };
    Ok((signed, written))
}

/// Reads `last-block.bin`, takes the address as `prefs` does, builds the body, signs. Errors keep the words of
/// those steps; a refusal of `sign` names the fee recipient of the request.
pub fn sign_envelope<P: Port>(
    client: &mut Client<P>,
    tree: &Tree,
    key: solo_api::KeyId,
    fee: Option<[u8; 20]>,
    root: Option<[u8; 32]>,
) -> Result<(sign::Signed, [u8; 20]), sign::Error> {
    let header = read_last_block(tree.dir()).map_err(sign::Error::Bad)?;
    let address = prefs_address(client, tree, key, fee)?;
    let slot = u64::from_le_bytes(header[..8].try_into().expect("8 bytes"));
    let root = root.unwrap_or_else(|| slot_root(DutyKind::PayloadEnvelope as u8, slot));
    let body = envelope_body(&header, &address, &root);
    match sign::sign(client, tree, key, DutyKind::PayloadEnvelope as u8, &body) {
        Ok(signed) => Ok((signed, address)),
        Err(sign::Error::Unchecked(m)) => Err(sign::Error::Unchecked(m)),
        Err(e) => Err(sign::Error::Bad(format!("{e}; the fee recipient for this request is {}", crate::admin::address_text(&address)))),
    }
}
