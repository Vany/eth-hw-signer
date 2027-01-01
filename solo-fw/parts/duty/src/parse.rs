//! The strict parse of a request body (§5.1, §8): kind, length, values, then the fork.
use solo_api::records::Schedule;
use solo_api::seams::{Claim, Duty, DutyKind};
use solo_api::{Refusal, wire};

use crate::schedule::epoch_of;

/// Where the epoch comes from (§5.1): the target of an attestation, else the epoch of the slot.
enum Epoch {
    Target(u64),
    Slot(u64),
}

/// `L` bytes at `at`, as they are: the one bounds check of this file.
fn bytes_at<const L: usize>(body: &[u8], at: usize) -> Result<[u8; L], Refusal> {
    body.get(at..).and_then(|t| t.first_chunk::<L>()).copied().ok_or(Refusal::BadRequest)
}

fn u64_at(body: &[u8], at: usize) -> Result<u64, Refusal> {
    bytes_at(body, at).map(u64::from_le_bytes)
}

fn u8_at(body: &[u8], at: usize) -> Result<u8, Refusal> {
    bytes_at(body, at).map(|[b]| b)
}

pub(crate) fn parse<'a>(kind: u8, body: &'a [u8], schedule: &Schedule) -> Result<Duty<'a>, Refusal> {
    let (kind, len) = match kind {
        0 => (DutyKind::Attestation, wire::ATTESTATION_BODY),
        1 => (DutyKind::Block, wire::BLOCK_BODY),
        2 => (DutyKind::ProposerPreferences, wire::PREFERENCES_BODY),
        3 => (DutyKind::PayloadAttestation, wire::PAYLOAD_ATTESTATION_BODY),
        4 => (DutyKind::PayloadEnvelope, wire::ENVELOPE_BODY),
        _ => return Err(Refusal::UnknownDuty),
    };
    if body.len() != len {
        return Err(Refusal::BadRequest);
    }
    let (claim, epoch) = values(kind, body)?;
    // The fork (§5.1): duties start at the `pq` entry.
    let pq = schedule.entries.iter().flatten().find(|e| e.pq).ok_or(Refusal::BeforeFork)?;
    let epoch = match epoch {
        Epoch::Target(epoch) => epoch,
        Epoch::Slot(slot) => epoch_of(schedule, slot)?,
    };
    if epoch < pq.epoch {
        return Err(Refusal::BeforeFork);
    }
    Ok(Duty { kind, claim, epoch, body })
}

/// The claim, and the epoch's source, from the body's little-endian values (§8).
fn values(kind: DutyKind, body: &[u8]) -> Result<(Claim, Epoch), Refusal> {
    Ok(match kind {
        DutyKind::Attestation => {
            let (source, target) = (u64_at(body, 48)?, u64_at(body, 88)?);
            // No chain accepts a source above the target, and recorded it would raise the source floor for good (§5.1).
            if source > target {
                return Err(Refusal::BadRequest);
            }
            (Claim::Attestation { source, target }, Epoch::Target(target))
        }
        DutyKind::Block => {
            // A block's slot names a leaf of the VRF tree, which has 2^32 (§8).
            let slot = u64_at(body, 0)?;
            if slot > u64::from(u32::MAX) {
                return Err(Refusal::BadRequest);
            }
            (Claim::Block { slot }, Epoch::Slot(slot))
        }
        DutyKind::ProposerPreferences => {
            let slot = u64_at(body, 32)?;
            // The fee recipient goes into the claim as it stands (§7.1); Begin holds it against the key's.
            let fee_recipient = bytes_at::<20>(body, 48)?;
            (Claim::ProposerPreferences { slot, fee_recipient }, Epoch::Slot(slot))
        }
        DutyKind::PayloadAttestation => {
            let (slot, present, available) = (u64_at(body, 32)?, u8_at(body, 40)?, u8_at(body, 41)?);
            if present > 1 || available > 1 {
                return Err(Refusal::BadRequest);
            }
            (Claim::PayloadAttestation { slot }, Epoch::Slot(slot))
        }
        DutyKind::PayloadEnvelope => {
            // As for a block: the slot names a leaf of the VRF tree, which has 2^32 (§8).
            let slot = u64_at(body, 0)?;
            if slot > u64::from(u32::MAX) {
                return Err(Refusal::BadRequest);
            }
            let fee_recipient = bytes_at::<20>(body, 112)?;
            (Claim::PayloadEnvelope { slot, fee_recipient }, Epoch::Slot(slot))
        }
    })
}
