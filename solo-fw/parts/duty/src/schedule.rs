//! The fork schedule (§5.1): the entry whose lengths hold at a slot, the version at an epoch, what may change, and
//! the hash of the entries a board holds.
use solo_api::records::{ForkEntry, Schedule};
use solo_api::{E_FLOOR_MS, MAX_FORKS, Refusal, wire};

/// An entry's epoch length, ms.
pub(crate) fn epoch_ms(e: &ForkEntry) -> u64 {
    u64::from(e.slot_ms) * u64::from(e.slots_per_epoch)
}

/// The entry checks (§5.1): positive lengths, an epoch of at least `E_FLOOR_MS`.
fn entry_ok(e: &ForkEntry) -> bool {
    e.slot_ms > 0 && e.slots_per_epoch > 0 && epoch_ms(e) >= E_FLOOR_MS
}

/// The number of present entries, as the wire counts them: `None` if a `Some` follows a `None`, and for no entry at
/// all, which is no schedule here either.
fn present(s: &Schedule) -> Option<usize> {
    wire::Keys::present(s)
}

/// Whether `new` may follow `entries` (§5.1): its epoch is above the last one's and never `u64::MAX`, its version is in
/// no earlier entry, the entry checks pass, and `pq` is on at most one entry.
fn append_ok(entries: &[Option<ForkEntry>], new: &ForkEntry) -> bool {
    let Some(last) = entries.iter().flatten().next_back() else { return false };
    new.epoch != u64::MAX
        && new.epoch > last.epoch
        && !entries.iter().flatten().any(|e| e.version == new.version)
        && entry_ok(new)
        && !(new.pq && entries.iter().flatten().any(|e| e.pq))
}

/// Whether this can be a board's first schedule (§5.1): an entry 0 of epoch 0 that passes the checks, then legal
/// appends; no `Some` after a `None`.
pub(crate) fn ok(s: &Schedule) -> bool {
    let Some(n) = present(s) else { return false };
    let Some(first) = s.entries.first().and_then(Option::as_ref) else { return false };
    first.epoch == 0 && entry_ok(first) && (1..n).all(|i| s.entries[i].is_some_and(|e| append_ok(&s.entries[..i], &e)))
}

/// Whether `next` is `now` plus one legal change (§5.1): one entry appended, every other field equal. Anything else is
/// false, no change too.
pub(crate) fn step_ok(now: &Schedule, next: &Schedule) -> bool {
    let (Some(n), Some(m)) = (present(now), present(next)) else { return false };
    m == n + 1 && now.entries[..n] == next.entries[..n] && next.entries[n].is_some_and(|e| append_ok(&now.entries[..n], &e))
}

/// `E_min` of §5.1, ms: the shortest epoch over every present entry; `E_FLOOR_MS` if there is none.
pub(crate) fn e_min_ms(s: &Schedule) -> u64 {
    s.entries.iter().flatten().map(epoch_ms).min().unwrap_or(E_FLOOR_MS)
}

/// SHAKE256, first 32 bytes, over the first `n` entries (§5.1), each as the 21 bytes of `wire::write_fork`, genesis
/// first. The buffer holds every entry the schedule can, so no write falls short.
pub(crate) fn hash(s: &Schedule, n: usize) -> [u8; 32] {
    let mut bytes = [0u8; MAX_FORKS * wire::FORK_LEN];
    let len = {
        let mut w = wire::Writer::new(&mut bytes);
        s.entries.iter().take(n).flatten().for_each(|e| {
            wire::write_fork(e, &mut w);
        });
        w.len
    };
    let mut out = [0; 32];
    keccak256::shake256(&[&bytes[..len]], &mut out);
    out
}

/// The epoch of `slot` (§5.1). An entry's lengths hold from its first slot to the next entry's. `BadRequest` if the
/// arithmetic overflows, as it can't on a legal schedule.
pub fn epoch_of(s: &Schedule, slot: u64) -> Result<u64, Refusal> {
    epoch_in(s, slot).ok_or(Refusal::BadRequest)
}

fn epoch_in(s: &Schedule, slot: u64) -> Option<u64> {
    let mut entries = s.entries.iter().flatten();
    let first = entries.next()?;
    let (mut e, mut first_slot, mut spe) = (first.epoch, 0, u64::from(first.slots_per_epoch));
    for next in entries {
        if epochs_after(e, first_slot, spe, slot)? < next.epoch {
            break;
        }
        first_slot = first_slot.checked_add(next.epoch.checked_sub(e)?.checked_mul(spe)?)?;
        (e, spe) = (next.epoch, u64::from(next.slots_per_epoch));
    }
    epochs_after(e, first_slot, spe, slot)
}

/// `e + (slot - first) / slots_per_epoch`, checked.
fn epochs_after(e: u64, first: u64, spe: u64, slot: u64) -> Option<u64> {
    e.checked_add(slot.checked_sub(first)?.checked_div(spe)?)
}

/// The version at `epoch`: the one of the last entry whose epoch is at or below it.
pub(crate) fn version_at(s: &Schedule, epoch: u64) -> Option<[u8; 4]> {
    s.entries.iter().flatten().rfind(|e| e.epoch <= epoch).map(|e| e.version)
}
