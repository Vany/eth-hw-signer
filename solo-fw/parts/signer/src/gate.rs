//! The gate before Begin and Finish, and the anomalies it lets through.
use super::*;

/// The phase's refusal, `None` for an active key.
pub fn phase_refusal(phase: Phase) -> Option<Refusal> {
    match phase {
        Phase::Active => None,
        Phase::FrozenAnomaly | Phase::FrozenDamage => Some(Refusal::KeyFrozen),
        Phase::Cold | Phase::Retired => Some(Refusal::KeyInactive),
    }
}

/// Board state, key, phase, item, then the pending anomalies. Gives the slot, and the record and item as the
/// store has them once all that passed.
pub fn open<P: Platform>(s: &mut Signer<P>, key: KeyId) -> Result<(usize, KeyRecord, KeyItem), Refusal> {
    match s.parts.store.state() {
        BoardState::Ready => {}
        BoardState::AwaitProvisioning => return Err(Refusal::NotProvisioned),
        BoardState::Frozen(_) | BoardState::Factory => return Err(Refusal::BoardFrozen),
    }
    // The store is never asked for a slot it hasn't got.
    let slot = s.slot(key)?;
    let mut record = *s.parts.store.key(key).ok_or(Refusal::UnknownKey)?;
    if let Some(refusal) = phase_refusal(record.phase) {
        return Err(refusal);
    }
    let item = *s.parts.store.item(key).ok_or(Refusal::KeyFrozen)?;
    s.board()?;
    // Once per request, never a loop: a store that says `RetryLater` needs `idle()` (an erase) or `clock` (a cut wait) to run.
    if s.keys[slot].pending > 0 {
        s.need_token(slot)?;
        record = anomaly::commit(s, slot)?;
        s.keys[slot].pending -= 1;
        if let Some(refusal) = phase_refusal(record.phase) {
            return Err(refusal);
        }
        if s.keys[slot].pending > 0 {
            return Err(s.no_token(slot));
        }
    }
    Ok((slot, record, item))
}
