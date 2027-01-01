//! The 40 bytes the board signs (§7.1): SSZ hash tree roots over SHA-256, the domain, the padded signing root.
use sha2::{Digest, Sha256};
use solo_api::records::{Network, Schedule};
use solo_api::seams::{Duty, DutyKind};
use solo_api::{Message, VrfProof, wire};

use crate::schedule::version_at;

const ZERO: [u8; 32] = [0; 32];
/// The body's tree is `WIDTH` chunks wide; the fields sit at these positions, randao_reveal at 0.
const WIDTH: usize = 13;
const FIELDS: [usize; 7] = [0, 2, 3, 4, 5, 10, 12];
/// The six roots the body carries for the positions after randao_reveal (`wire::BLOCK_BODY`).
const CARRIED: [usize; 6] = [2, 3, 4, 5, 10, 12];
const ROOTS_AT: usize = 8 + 8 + 32 + 32;
/// Where the body's upper siblings start: after slot, proposer, parent, old mix and the six field roots.
pub(crate) const UPPER_AT: usize = ROOTS_AT + 6 * 32;

/// `SHA-256(a | b)`.
fn hash(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new_with_prefix(a);
    h.update(b);
    h.finalize().into()
}

/// `bytes` as one chunk: little endian, zero-padded to 32 (§8).
fn chunk<const L: usize>(bytes: &[u8; L]) -> [u8; 32] {
    let mut c = ZERO;
    if let Some(head) = c.get_mut(..L) {
        head.copy_from_slice(bytes);
    }
    c
}

/// `L` bytes at `at`.
fn field<const L: usize>(bytes: &[u8], at: usize) -> Option<[u8; L]> {
    bytes.get(at..).and_then(|t| t.first_chunk::<L>()).copied()
}

/// The SSZ root of `chunks`, which the caller pads with zero chunks to a power of two: pairwise `hash` from the
/// bottom, in place.
fn merkleize(chunks: &mut [[u8; 32]]) -> Option<[u8; 32]> {
    let mut n = chunks.len();
    while n > 1 {
        n /= 2;
        for k in 0..n {
            let pair: &[[u8; 32]; 2] = chunks.get(2 * k..2 * k + 2)?.try_into().ok()?;
            let node = hash(&pair[0], &pair[1]);
            *chunks.get_mut(k)? = node;
        }
    }
    Some(*chunks.first()?)
}

/// EIP-7916's progressive root, from `n`: `P(c, n)` is the zero chunk if `c` is empty, else
/// `H(M(c[..n] padded to n), P(c[n..], 4n))`: the tree grows to the right, as the official library's data shows.
fn progressive(chunks: &[[u8; 32]], n: usize) -> Option<[u8; 32]> {
    if chunks.is_empty() {
        return Some(ZERO);
    }
    let (head, rest) = chunks.split_at(n.min(chunks.len()));
    let mut padded = [ZERO; 16]; // under a width of 13, `n` is 1, 4 or 16; five fields of an envelope fit: 1 then 4
    padded.get_mut(..head.len())?.copy_from_slice(head);
    Some(hash(&merkleize(padded.get_mut(..n)?)?, &progressive(rest, 4 * n)?))
}

/// The randao_reveal's root (§8): a vector of 33 values of 40 bytes, each the hash of its first 32 bytes and its
/// other 8 padded, merkleized over 64 chunks.
fn randao_root(reveal: &VrfProof) -> Option<[u8; 32]> {
    let mut chunks = [ZERO; 64];
    for (c, v) in chunks.iter_mut().zip(reveal) {
        *c = hash(&field::<32>(v, 0)?, &chunk(&field::<8>(v, 32)?));
    }
    merkleize(&mut chunks)
}

/// The body root of a block body and its reveal: the progressive root of the 13-wide body tree hashed with the
/// `active` mask, a bit per position that has a field. `None` if the body isn't `BLOCK_BODY` long.
fn body_root(body: &[u8], reveal: &VrfProof) -> Option<[u8; 32]> {
    if body.len() != wire::BLOCK_BODY {
        return None;
    }
    let mut tree = [ZERO; WIDTH];
    tree[0] = randao_root(reveal)?;
    for (pos, root) in CARRIED.iter().zip(body.get(ROOTS_AT..)?.as_chunks::<32>().0) {
        tree[*pos] = *root;
    }
    // The `active` mask (EIP-7916): bit k of byte k/8, least significant first, for each position that has a field.
    let mut active = ZERO;
    for pos in FIELDS {
        active[pos / 8] |= 1 << (pos % 8);
    }
    Some(hash(&progressive(&tree, 1)?, &active))
}

/// The old mix in the body.
const OLD_MIX_AT: usize = 48;
/// 25 nodes after the 22 upper siblings.
const NODES_AT: usize = UPPER_AT + 22 * 40;
/// `randao_mixes` holds this many entries; the mix leaf's index is the epoch modulo this.
const MIXES: u64 = 65536;
/// 16 siblings of the mix entry, leaf up.
const MIX_SIBLINGS: usize = 16;
/// `randao_mixes` is place 13; the group of 16 holds places 5–20, so index 8.
const MIXES_PLACE: u64 = 8;
/// 4 siblings of `randao_mixes`.
const MIXES_SIBLINGS: usize = 4;
/// `latest_block_header` is place 4; the group of 4 holds places 1–4, so index 3.
const HEADER_PLACE: u64 = 3;
/// 2 siblings of `latest_block_header`.
const HEADER_SIBLINGS: usize = 2;
/// `DOMAIN_RANDAO`.
const DOMAIN_RANDAO: [u8; 4] = [0x02, 0x00, 0x00, 0x00];

/// Climb `leaf` with `siblings`; an even index puts the node on the left, then the index is halved.
fn climb(mut node: [u8; 32], mut index: u64, siblings: &[[u8; 32]]) -> [u8; 32] {
    for sibling in siblings {
        node = if index % 2 == 0 { hash(&node, sibling) } else { hash(sibling, &node) };
        index /= 2;
    }
    node
}

/// The new mix: `sha256(old mix ‖ reveal[0] ‖ DOMAIN_RANDAO)`. `reveal[0]` is the first 40 bytes of the proof.
fn new_mix(body: &[u8], reveal: &VrfProof) -> Option<[u8; 32]> {
    let old = field::<32>(body, OLD_MIX_AT)?;
    let mut h = Sha256::new_with_prefix(old);
    h.update(reveal.first()?);
    h.update(DOMAIN_RANDAO);
    Some(h.finalize().into())
}

/// The header the board hashes into `latest_block_header`: state root zero, body root as computed.
fn header_leaf(body: &[u8], body_root: &[u8; 32]) -> Option<[u8; 32]> {
    let mut header = [0u8; 112];
    header[..48].copy_from_slice(body.get(..48)?);
    header[80..].copy_from_slice(body_root);
    header_root(&header)
}

/// The state root of a block from the body, the body root and the reveal (§8). The index is `epoch` mod 65 536.
fn state_root(body: &[u8], body_root: &[u8; 32], reveal: &VrfProof, epoch: u64) -> Option<[u8; 32]> {
    if body.len() != wire::BLOCK_BODY {
        return None;
    }
    let mix = new_mix(body, reveal)?;
    let nodes = body.get(NODES_AT..)?.as_chunks::<32>().0;
    let (mix_sib, rest_nodes) = nodes.split_at_checked(MIX_SIBLINGS)?;
    let mixes = climb(mix, epoch % MIXES, mix_sib);
    let (mixes_sib, rest_nodes) = rest_nodes.split_at_checked(MIXES_SIBLINGS)?;
    let group16 = climb(mixes, MIXES_PLACE, mixes_sib);
    let (header_sib, last) = rest_nodes.split_at_checked(HEADER_SIBLINGS)?;
    let group4 = climb(header_leaf(body, body_root)?, HEADER_PLACE, header_sib);
    let [genesis_time, rest, mask] = last else { return None };
    // From the deepest group outward: h(group of 16, rest), h(group of 4, that), h(genesis_time, that), h(that, mask).
    let mut root = hash(&group16, rest);
    root = hash(&group4, &root);
    root = hash(genesis_time, &root);
    Some(hash(&root, mask))
}

/// The finished 112-byte header from body, reveal and epoch: slot, proposer, parent, state root, body root.
pub fn block_header(body: &[u8], reveal: &VrfProof, epoch: u64) -> Option<[u8; 112]> {
    let body_root = body_root(body, reveal)?;
    let state_root = state_root(body, &body_root, reveal, epoch)?;
    let mut header = [0u8; 112];
    header[..48].copy_from_slice(body.get(..48)?);
    header[48..80].copy_from_slice(&state_root);
    header[80..].copy_from_slice(&body_root);
    Some(header)
}

/// `BeaconBlockHeader` from its 112 bytes: slot, proposer_index, parent_root, state_root, body_root.
fn header_root(header: &[u8]) -> Option<[u8; 32]> {
    let mut tree = [
        chunk(&field::<8>(header, 0)?),
        chunk(&field::<8>(header, 8)?),
        field::<32>(header, 16)?,
        field::<32>(header, 48)?,
        field::<32>(header, 80)?,
        ZERO,
        ZERO,
        ZERO,
    ];
    merkleize(&mut tree)
}

/// `BeaconBlockHeader` of a block body, its reveal and the duty's epoch.
fn block_root(body: &[u8], reveal: &VrfProof, epoch: u64) -> Option<[u8; 32]> {
    header_root(&block_header(body, reveal, epoch)?)
}

/// The object root (§8): the container the duty signs, as SSZ hash tree roots. `None` for a body of another length,
/// a block without its reveal, or a reveal with another kind.
fn object(duty: &Duty, reveal: Option<&VrfProof>) -> Option<[u8; 32]> {
    let body = duty.body;
    match (duty.kind, reveal) {
        // AttestationData: slot, index, beacon_block_root, source and target (checkpoint containers: epoch, root).
        (DutyKind::Attestation, None) if body.len() == wire::ATTESTATION_BODY => merkleize(&mut [
            chunk(&field::<8>(body, 0)?),
            chunk(&field::<8>(body, 8)?),
            field::<32>(body, 16)?,
            hash(&chunk(&field::<8>(body, 48)?), &field::<32>(body, 56)?),
            hash(&chunk(&field::<8>(body, 88)?), &field::<32>(body, 96)?),
            ZERO,
            ZERO,
            ZERO,
        ]),
        (DutyKind::Block, Some(reveal)) if body.len() == wire::BLOCK_BODY => block_root(body, reveal, duty.epoch),
        // ProposerPreferences: dependent_root, proposal_slot, validator_index, fee_recipient, target_gas_limit.
        (DutyKind::ProposerPreferences, None) if body.len() == wire::PREFERENCES_BODY => merkleize(&mut [
            field::<32>(body, 0)?,
            chunk(&field::<8>(body, 32)?),
            chunk(&field::<8>(body, 40)?),
            chunk(&field::<20>(body, 48)?),
            chunk(&field::<8>(body, 68)?),
            ZERO,
            ZERO,
            ZERO,
        ]),
        // PayloadAttestationData: beacon_block_root, slot, payload_present, blob_data_available.
        (DutyKind::PayloadAttestation, None) if body.len() == wire::PAYLOAD_ATTESTATION_BODY => merkleize(&mut [
            field::<32>(body, 0)?,
            chunk(&field::<8>(body, 32)?),
            chunk(&field::<1>(body, 40)?),
            chunk(&field::<1>(body, 41)?),
        ]),
        (DutyKind::PayloadEnvelope, None) if body.len() == wire::ENVELOPE_BODY => envelope_root(body),
        _ => None,
    }
}

/// The envelope's root: the payload climbed from the fee recipient through the four nodes, hashed with the mask of
/// 19 active fields; then the progressive root of `[payload, requests, chunk(u64::MAX), block_root, parent_root]`,
/// hashed with the mask of 5. `builder_index`, the block root and the parent root are written here, never read from
/// the request.
fn envelope_root(body: &[u8]) -> Option<[u8; 32]> {
    let header = body.get(..112)?;
    let block = header_root(header)?;
    let parent = field::<32>(header, 16)?;
    let fee = field::<20>(body, 112)?;
    let nodes = [
        field::<32>(body, 132)?,
        field::<32>(body, 164)?,
        field::<32>(body, 196)?,
        field::<32>(body, 228)?,
    ];
    let requests = field::<32>(body, 260)?;
    // Climb: state_root right, H(receipts, logs_bloom) right, progressive rest from field 5 right, parent_hash left.
    let mut n = hash(&chunk(&fee), &nodes[0]);
    n = hash(&n, &nodes[1]);
    n = hash(&n, &nodes[2]);
    n = hash(&nodes[3], &n);
    let mut payload_mask = ZERO;
    for pos in 0..19 {
        payload_mask[pos / 8] |= 1 << (pos % 8);
    }
    let payload = hash(&n, &payload_mask);
    let chunks = [payload, requests, chunk(&u64::MAX.to_le_bytes()), block, parent];
    let mut envelope_mask = ZERO;
    for pos in 0..5 {
        envelope_mask[pos / 8] |= 1 << (pos % 8);
    }
    Some(hash(&progressive(&chunks, 1)?, &envelope_mask))
}

/// The domain type of each duty (§7.1).
fn domain_type(kind: DutyKind) -> [u8; 4] {
    match kind {
        DutyKind::Attestation => [1, 0, 0, 0],
        DutyKind::Block => [0; 4],
        DutyKind::ProposerPreferences => [0x0d, 0, 0, 0],
        DutyKind::PayloadAttestation => [0x0c, 0, 0, 0],
        DutyKind::PayloadEnvelope => [0x0b, 0, 0, 0],
    }
}

/// The padded signing root from an object root and a domain type: `H(object, domain)`, then 8 zero bytes.
fn signed(object: [u8; 32], domain_type: [u8; 4], epoch: u64, network: &Network, schedule: &Schedule) -> Option<Message> {
    let version = version_at(schedule, epoch)?;
    let fork_data = hash(&chunk(&version), &network.genesis_validators_root);
    let mut domain = [0; 32];
    domain[..4].copy_from_slice(&domain_type);
    domain[4..].copy_from_slice(&fork_data[..28]);
    let mut m = [0; 40];
    m[..32].copy_from_slice(&hash(&object, &domain));
    Some(m)
}

/// The padded signing root (§7.1): `H(object root, domain)`, then 8 zero bytes. The domain is the type and the
/// first 28 bytes of `H(version padded to 32, genesis_validators_root)`, the version at the duty's epoch.
///
/// No error path: this is only called with a duty `parse` returned and the same schedule. A block without a reveal,
/// a reveal with another kind, or a body of another length give the all-zero message, never a panic.
pub(crate) fn message(duty: &Duty, reveal: Option<&VrfProof>, network: &Network, schedule: &Schedule) -> Message {
    object(duty, reveal).and_then(|object| signed(object, domain_type(duty.kind), duty.epoch, network, schedule)).unwrap_or([0; 40])
}

/// The block message of an envelope: the block's domain type, the version at the epoch of the slot, from the first
/// 112 bytes. `None` unless `duty` is an envelope whose header hashes. The all-zero message may be returned; the
/// signer refuses it.
pub(crate) fn envelope_block_message(duty: &Duty, network: &Network, schedule: &Schedule) -> Option<Message> {
    if duty.kind != DutyKind::PayloadEnvelope {
        return None;
    }
    let object = header_root(duty.body.get(..112)?)?;
    signed(object, domain_type(DutyKind::Block), duty.epoch, network, schedule)
}
