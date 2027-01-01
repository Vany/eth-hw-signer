//! KEY_STATUS, KEYS and NONCE. All three write nothing and work on a frozen board; the key's status needs the
//! store to have the key and its item.
use super::*;

/// `Phase` in its order from 0.
fn phase_code(phase: Phase) -> u8 {
    match phase {
        Phase::Active => 0,
        Phase::Cold => 1,
        Phase::FrozenAnomaly => 2,
        Phase::FrozenDamage => 3,
        Phase::Retired => 4,
    }
}

/// 0 awaits provisioning, 1 ready, 2 frozen, 3 factory.
fn board_code(state: BoardState) -> u8 {
    match state {
        BoardState::AwaitProvisioning => 0,
        BoardState::Ready => 1,
        BoardState::Frozen(_) => 2,
        BoardState::Factory => 3,
    }
}

/// `key u8` in, the key's status out, in every board state.
pub fn key_status<P: Platform>(s: &mut Signer<P>, payload: &[u8], reply: &mut [u8; wire::MAX_REPLY]) -> Result<usize, Refusal> {
    let mut r = wire::Reader(payload);
    let (Some(key), Some(())) = (r.u8(), r.end()) else { return Err(Refusal::BadRequest) };
    let slot = s.slot(key)?;
    let (Some(record), Some(item)) = (s.parts.store.key(key), s.parts.store.item(key)) else { return Err(Refusal::UnknownKey) };
    // An anomaly whose commit's answer was lost is counted twice here until the next request settles it (§7.4).
    // Whole tokens now; without a board record there is no `E_min` to refill by.
    let ram = &s.keys[slot];
    let board = s.parts.store.board();
    let level = match board {
        Some(board) => level(s.now, ram, s.parts.duties.e_min_ms(&board.schedule)),
        _ => record.bucket,
    };
    let status = wire::KeyStatus {
        next_leaf: record.next_leaf,
        open: record.in_flight.filter(|f| f.stage == Stage::Open).map(|f| f.e),
        tokens: (level >> 32) as u32,
        anomalies: record.anomalies.saturating_sub(record.anomaly_base).saturating_add(ram.pending),
        cap_refusals: ram.cap_refusals,
        phase: phase_code(record.phase),
        board: board_code(s.parts.store.state()),
        marks: record.marks,
        pubkey: item.pubkey,
        b: item.b,
        range: item.range,
        ceiling: board.map_or(0, |board| board.ceilings[slot]),
        s_in: board.map_or(0, |board| board.s_in(key)),
        fee: record.fee.map(|address| wire::Fee { address, at: record.fee_at }),
        occasional: {
            let mut leaves = [0; 4];
            let n = usize::from(record.occasional_len.min(4));
            leaves[..n].copy_from_slice(&record.occasional[..n]);
            leaves
        },
        occasional_len: record.occasional_len.min(4),
    };
    let mut w = wire::Writer::new(reply);
    status.write(&mut w).ok_or(Refusal::CommitFailed)?;
    Ok(w.len)
}

/// The board's schedule with its hash, then one entry per tombstone, in the board record's order. It answers
/// whenever the board has a record, frozen or not; else `BoardFrozen`, and `NotProvisioned` while the board awaits
/// provisioning.
pub fn keys<P: Platform>(s: &mut Signer<P>, payload: &[u8], reply: &mut [u8; wire::MAX_REPLY]) -> Result<usize, Refusal> {
    if !payload.is_empty() {
        return Err(Refusal::BadRequest);
    }
    if s.parts.store.state() == BoardState::AwaitProvisioning {
        return Err(Refusal::NotProvisioned);
    }
    let board = s.board()?;
    let mut w = wire::Writer::new(reply);
    wire::Keys::write_head(s.schedule_hash(&board.schedule), &board.schedule, &mut w).ok_or(Refusal::CommitFailed)?;
    for t in board.tombstones.iter().flatten() {
        // A slot the store has no record for holds a damaged key, as `Store::key` says: never "in no slot".
        let phase = t.slot.map(|key| s.parts.store.key(key).map_or(Phase::FrozenDamage, |r| r.phase));
        let entry = wire::KeyEntry { pubkey_hash: t.pubkey_hash, s_in: t.s_in, slot: t.slot, phase: phase.map(phase_code) };
        entry.write(&mut w).ok_or(Refusal::CommitFailed)?;
    }
    Ok(w.len)
}

/// 32 bytes from the entropy source, kept; the 33rd nonce drops the first.
pub fn nonce<P: Platform>(s: &mut Signer<P>, payload: &[u8], reply: &mut [u8; wire::MAX_REPLY]) -> Result<usize, Refusal> {
    if !payload.is_empty() {
        return Err(Refusal::BadRequest);
    }
    let nonce = s.parts.entropy.random32().ok_or(Refusal::Busy)?;
    if s.nonce_len == NONCES {
        s.drop_nonce(0);
    }
    s.nonces[s.nonce_len] = nonce;
    s.nonce_len += 1;
    reply[..32].copy_from_slice(&nonce);
    Ok(32)
}
