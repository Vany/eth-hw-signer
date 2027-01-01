//! Begin. The leaf is written down before the first randomizer is computed, and R0 leaves only once it is stored.
use super::*;

/// The duty rules on the record's marks (§7.1). A preference's rule is its slot's alone; its fee recipient is the
/// gate's (§7.1). A slot duty is refused also below the source mark: an honest one never is, as a source is justified
/// only once its epoch has ended; so slot duties stay apart after a `Recover` or a `Raise`, which move epoch marks
/// only. No epoch is turned into a slot: a fork dated later would move it.
fn claim_ok(claim: &Claim, epoch: u64, marks: &Marks) -> bool {
    let floor = marks.att_source_min;
    match *claim {
        Claim::Attestation { source, target } => target >= marks.att_target_next && source >= floor,
        Claim::Block { slot } => slot >= marks.block_slot_next && epoch >= floor,
        Claim::ProposerPreferences { slot, .. } => slot >= marks.prefs_slot_next && epoch >= floor,
        Claim::PayloadAttestation { slot } => slot >= marks.ptc_slot_next && epoch >= floor,
        // The envelope has no watermark and no epoch floor; its rule is `envelope_ok`.
        Claim::PayloadEnvelope { .. } => true,
    }
}

/// Step 7 of Begin: the marks after a signature of `claim`, never lowered; `BadRequest` where a `+ 1` would overflow.
fn raised(marks: &Marks, claim: &Claim) -> Result<Marks, Refusal> {
    let next = |last: u64| last.checked_add(1).ok_or(Refusal::BadRequest);
    let mut m = *marks;
    match *claim {
        Claim::Attestation { source, target } => {
            m.att_target_next = m.att_target_next.max(next(target)?);
            m.att_source_min = m.att_source_min.max(source);
        }
        Claim::Block { slot } => m.block_slot_next = m.block_slot_next.max(next(slot)?),
        Claim::ProposerPreferences { slot, .. } => m.prefs_slot_next = m.prefs_slot_next.max(next(slot)?),
        Claim::PayloadAttestation { slot } => m.ptc_slot_next = m.ptc_slot_next.max(next(slot)?),
        Claim::PayloadEnvelope { .. } => {}
    }
    Ok(m)
}

/// §7.1: an envelope is for the block this key signed last, and that block has no other envelope. The seam may
/// return the all-zero message; this refuses it. The same-`M` shortcut of the other duties does not skip this.
fn envelope_ok(record: &KeyRecord, block_m: Option<Message>, m: Message) -> bool {
    let Some(block_m) = block_m.filter(|b| *b != [0; 40]) else { return false };
    record.last_m[DutyKind::Block as usize] == Some(block_m)
        && record.last_m[DutyKind::PayloadEnvelope as usize].is_none_or(|stored| stored == m)
}

/// The steps of Begin, 1 to 10.
pub fn begin<P: Platform>(s: &mut Signer<P>, payload: &[u8], reply: &mut [u8; wire::MAX_REPLY]) -> Result<usize, Refusal> {
    let begin = wire::Begin::read(payload).ok_or(Refusal::BadRequest)?;
    let (slot, record, item) = gate::open(s, begin.key)?;
    let board = s.parts.store.board().ok_or(Refusal::BoardFrozen)?;
    let duty = s.parts.duties.parse(begin.kind, begin.body, &board.schedule)?;
    // 0 is no ceiling at all, so not even epoch 0.
    if board.ceilings[slot] == 0 || duty.epoch > board.ceilings[slot] {
        return Err(Refusal::AboveCeiling);
    }
    // §7.1: a preference or an envelope pays the address the admin set for this key, and nothing else. Before the
    // cache and the open entry, so that it holds for a message sent again too; a plain refusal, nothing written.
    if let Claim::ProposerPreferences { fee_recipient, .. } | Claim::PayloadEnvelope { fee_recipient, .. } = duty.claim {
        if record.fee != Some(fee_recipient) {
            return Err(Refusal::WrongFee);
        }
    }
    // While the store is paced, Busy before any unseal, token, PRF or R0.
    if s.parts.store.pacing().1 > 0 {
        return Err(Refusal::Busy);
    }
    // 2: a block's reveal, from the VRF secret, against the sealed root. It is made inside the context that keeps it:
    // each move less is one copy less that no drop wipes.
    let mut context = Context { e: 0, leaf: begin.leaf, path: begin.path, reveal: None };
    if duty.kind == DutyKind::Block {
        let proof = context.reveal.insert(Reveal([[0; 40]; 33]));
        let mut leads = false;
        let (duties, vrf_item) = (&s.parts.duties, &item);
        unseal(s, vrf_item, Secret::Vrf, &mut |seed| {
            leads = duties.reveal(seed, &duty, &vrf_item.vrf_root, &mut proof.0);
        })?;
        if !leads {
            return Err(Refusal::WrongReveal);
        }
    }
    let m = s.parts.duties.message(&duty, context.reveal.as_ref().map(|r| &r.0), &item.network, &board.schedule);
    // 3: the same message as the last released signature: answered from the cache, no write.
    if let Some(cache) = s.keys[slot].cache.as_ref().filter(|cache| cache.m == m) {
        return signed(reply, &cache.signature, cache.reveal.as_ref());
    }
    // 4: the same message as an open entry.
    let mut current = record;
    let entry = record.in_flight.filter(|f| f.stage == Stage::Open && f.m == m);
    let (open, charge) = match entry {
        Some(f) => {
            if s.parts.lean.climb(&item.pubkey.p, f.e, &begin.leaf, &begin.path) != item.pubkey.root {
                return Err(Refusal::WrongPath);
            }
            // Without an R0 the entry's leaf is paid for at the second commit. A commit that would wait for an erase is
            // `Busy` here, before the PRF secret is opened: else each repeat would open it for no token.
            if f.r0.is_none() {
                if s.parts.store.starved() {
                    return Err(Refusal::Busy);
                }
                s.need_token(slot)?;
            }
            (f, 1)
        }
        None => {
            // 5: the duty rules, the epoch floor among them; the same message again passes, and gets a new leaf.
            // The envelope's rule is its own and is never skipped by that shortcut.
            if duty.kind == DutyKind::PayloadEnvelope {
                let block_m = s.parts.duties.envelope_block_message(&duty, &item.network, &board.schedule);
                if !envelope_ok(&record, block_m, m) {
                    return Err(Refusal::WrongBlock);
                }
            } else {
                let again = record.last_m[duty.kind as usize] == Some(m);
                if !again && !claim_ok(&duty.claim, duty.epoch, &record.marks) {
                    return Err(Refusal::Slashable);
                }
            }
            // 6: the next leaf must be one this copy's range holds, and the path must lead to the root at it.
            let e = record.next_leaf;
            if !item.range.holds(e) || e == u32::MAX {
                return Err(Refusal::LeavesUsedUp);
            }
            if s.parts.lean.climb(&item.pubkey.p, e, &begin.leaf, &begin.path) != item.pubkey.root {
                return Err(Refusal::WrongPath);
            }
            s.need_token(slot)?;
            // 7: commit 1, the leaf and the floors.
            let written = InFlight { e, m, r0: None, stage: Stage::Open };
            let mut next = record;
            next.next_leaf = e + 1;
            next.marks = raised(&record.marks, &duty.claim)?;
            next.last_m[duty.kind as usize] = Some(m);
            // A block with a new `M` empties the envelope's place in this same write; the same block again leaves it.
            if duty.kind == DutyKind::Block && record.last_m[DutyKind::Block as usize] != Some(m) {
                next.last_m[DutyKind::PayloadEnvelope as usize] = None;
            }
            next.in_flight = Some(written);
            // 8
            current = s.commit_key(slot, &mut next, 1, false)?;
            if current.in_flight != Some(written) {
                return Err(Refusal::CommitFailed);
            }
            (written, 0)
        }
    };
    // The one place the context is kept: every check of the entry has passed, and the path and the reveal move once.
    let (e, stored) = (open.e, open.m);
    s.keys[slot].context = Some(Context { e, ..context });
    // An entry that has its R0 is answered as it stands: no PRF secret, no write.
    if let Some(r0) = open.r0 {
        return write_reply(reply, &[&[wire::BEGUN], &e.to_be_bytes(), &r0, &stored]);
    }
    // 9: the first randomizer, over the entry as stored.
    let mut r0 = None;
    let (lean, prf_item) = (&s.parts.lean, &item);
    unseal(s, prf_item, Secret::Prf, &mut |prf| {
        r0 = lean.r0(prf, &prf_item.pubkey.p, &stored, e);
    })?;
    let Some(r0) = r0 else { return Err(anomaly::record(s, slot, Refusal::SelfCheckFailed)) };
    // 10: commit 2, the entry with R0; the reply is taken from what this commit returned.
    let written = InFlight { e, m: stored, r0: Some(r0), stage: Stage::Open };
    current.in_flight = Some(written);
    let back = s.commit_key(slot, &mut current, charge, false)?;
    let Some(f) = back.in_flight.filter(|f| *f == written) else { return Err(Refusal::CommitFailed) };
    let r0 = f.r0.ok_or(Refusal::CommitFailed)?;
    write_reply(reply, &[&[wire::BEGUN], &f.e.to_be_bytes(), &r0, &f.m])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stored all-zero block message never equals a zero block message from the seam; a real one does.
    #[test]
    fn envelope_ok_refuses_the_all_zero_block_message() {
        let mut record = KeyRecord::new(0);
        record.last_m[DutyKind::Block as usize] = Some([0; 40]);
        assert!(!envelope_ok(&record, Some([0; 40]), [1; 40]));
        record.last_m[DutyKind::Block as usize] = Some([1; 40]);
        assert!(envelope_ok(&record, Some([1; 40]), [2; 40]));
    }
}
