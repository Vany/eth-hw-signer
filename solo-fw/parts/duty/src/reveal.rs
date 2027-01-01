//! The block slot's VRF reveal (§8): the secret batch, the levels below it, and the climb of all 32 levels.
use solo_api::seams::{Duty, DutyKind};
use solo_api::{VrfProof, VrfValue, wire};

use crate::message::UPPER_AT;

/// Bytes of a VRF value.
const LEN: usize = 40;
/// The VRF tree's depth: one leaf per `u32` slot.
const DEPTH: usize = 32;
/// A secret batch covers an aligned subtree of 1024 slots.
const BATCH_LOG: usize = 10;
const BATCH: usize = 1 << BATCH_LOG;
/// The levels inside a batch; the `DEPTH - LOWER` above it come from the body.
const LOWER: usize = BATCH_LOG;
const UPPER: usize = DEPTH - LOWER;

/// `SHAKE256` of `parts`, the first 40 bytes.
fn shake40(parts: &[&[u8]]) -> VrfValue {
    let mut out = [0; LEN];
    keccak256::shake256(parts, &mut out);
    out
}

/// The slot and the 22 upper siblings of a well-formed block body; anything else is `None`.
fn block<'a>(duty: &Duty<'a>) -> Option<(u64, &'a [VrfValue; UPPER])> {
    if duty.kind != DutyKind::Block || duty.body.len() != wire::BLOCK_BODY {
        return None;
    }
    let (slot, upper) = (duty.body.first_chunk::<8>()?, duty.body.get(UPPER_AT..UPPER_AT + UPPER * LEN)?);
    Some((u64::from_le_bytes(*slot), upper.as_chunks::<LEN>().0.try_into().ok()?))
}

/// `out[0]` is the slot's secret, `out[1..=10]` its siblings at heights 0 to 9, `out[11..]` the body's 22 upper
/// siblings. `false` if the 32 levels don't end at `vrf_root`; `out` is then all zero.
pub(crate) fn reveal(seed: &[u8; 32], duty: &Duty, vrf_root: &VrfValue, out: &mut VrfProof) -> bool {
    out.fill([0; LEN]);
    let Some((slot, upper)) = block(duty) else { return false };
    // One buffer of 1024 values, 40 960 bytes of stack (§8 allows two, about 82 KB): the batch's secrets, then its
    // levels hashed in place.
    let mut level = [[0; LEN]; BATCH];
    let ok = climb(seed, slot, upper, vrf_root, out, &mut level);
    // On every path: the batch holds a thousand future reveals.
    keccak256::wipe(level.as_flattened_mut());
    if !ok {
        // `out[0]` is a real, unrevealed secret by now.
        keccak256::wipe(out.as_flattened_mut());
    }
    ok
}

/// Fills `out` for `slot` from the batch hashed into `level`; whether the climb ends at `vrf_root`.
fn climb(
    seed: &[u8; 32],
    slot: u64,
    upper: &[VrfValue; UPPER],
    vrf_root: &VrfValue,
    out: &mut VrfProof,
    level: &mut [VrfValue; BATCH],
) -> bool {
    let batch = slot >> BATCH_LOG;
    let i = (slot % BATCH as u64) as usize;
    keccak256::shake256(&[b"VRF_SECRET", seed, &batch.to_le_bytes()], level.as_flattened_mut());
    out[0] = level[i];
    // The leaves take the secrets' place: SHAKE256("VRF_LEAF" | secret | LE64(index)), checked as a duty's slot
    // need not have come through `parse`.
    for (j, value) in level.iter_mut().enumerate() {
        let Some(index) = slot.checked_sub(i as u64).and_then(|first| first.checked_add(j as u64)) else { return false };
        *value = shake40(&[b"VRF_LEAF", value, &index.to_le_bytes()]);
    }
    let mut node = level[i];
    // Each sibling goes straight to its place in `out`, before its level is hashed over.
    for (h, sibling) in out[1..=LOWER].iter_mut().enumerate() {
        *sibling = level[(i >> h) ^ 1];
        for k in 0..BATCH >> (h + 1) {
            level[k] = shake40(&[&level[2 * k], &level[2 * k + 1]]);
        }
    }
    out[LOWER + 1..].copy_from_slice(upper);
    // Bit `h` of the slot says whether the running node is the right child at height `h`.
    for (h, sibling) in (0..DEPTH).zip(&out[1..]) {
        let (left, right) = if (slot >> h) & 1 == 0 { (&node, sibling) } else { (sibling, &node) };
        node = shake40(&[left, right]);
    }
    node == *vrf_root
}
