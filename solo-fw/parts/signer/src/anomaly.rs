//! Anomalies (§7.4). Each is written once: at once when there is a whole token, else pending until the gate
//! writes it. A commit repeated after a lost answer writes the same number, so one anomaly is never counted twice.
use super::*;

/// The record with the RAM's goal written, and the key frozen once `F` anomalies are past the base; the phase
/// stays what it is otherwise. The one rule, for every commit that counts the pending anomalies.
pub fn count(record: &mut KeyRecord, goal: u32) {
    record.anomalies = goal;
    if record.anomalies.saturating_sub(record.anomaly_base) >= F {
        record.phase = Phase::FrozenAnomaly;
    }
}

/// Writes the anomaly the RAM wants stored: the goal's `anomalies`, one token charged, and phase `FrozenAnomaly`
/// once `anomalies - anomaly_base >= F`. Gives the record as read back; the error is as in errors.rs, and the caller decides
/// what becomes of `pending`.
pub fn commit<P: Platform>(s: &mut Signer<P>, slot: usize) -> Result<KeyRecord, Refusal> {
    let mut next = *s.parts.store.key(slot as KeyId).ok_or(Refusal::UnknownKey)?;
    count(&mut next, s.keys[slot].goal);
    s.commit_key(slot, &mut next, 1, false)
}

/// The one commit of an admin order about a key, `SetFee`'s and `Raise`'s. It charges no token and counts the
/// pending anomalies, so that the order doesn't forget them, freezing the key once they reach `F`. A sleeping copy
/// keeps its phase, and has nothing pending: no request of it passes the gate.
pub fn settle<P: Platform>(s: &mut Signer<P>, slot: usize, next: &mut KeyRecord) -> Result<KeyRecord, Refusal> {
    let counts = next.phase != Phase::Cold;
    if counts {
        count(next, s.keys[slot].goal);
    }
    let back = s.commit_key(slot, next, 0, true)?;
    if counts {
        s.keys[slot].pending = 0;
    }
    Ok(back)
}

/// A newly found anomaly, counted in the RAM's goal first. Written at once when there is a whole token, else it
/// stays pending. The refusal of the step that found it is returned either way.
pub fn record<P: Platform>(s: &mut Signer<P>, slot: usize, refusal: Refusal) -> Refusal {
    let ram = &mut s.keys[slot];
    ram.goal = ram.goal.saturating_add(1);
    let written = matches!(s.whole(&s.keys[slot]), Ok(true)) && commit(s, slot).is_ok();
    if !written {
        let ram = &mut s.keys[slot];
        ram.pending = ram.pending.saturating_add(1);
    }
    refusal
}
