//! ADMIN. The nonce, the board id, the board state and the authorization are checked while the nonce stays;
//! only then is it dropped, before the act runs.
use super::*;

/// An admin order.
pub fn admin<P: Platform>(s: &mut Signer<P>, payload: &[u8]) -> Result<usize, Refusal> {
    let admin = wire::Admin::read(payload).ok_or(Refusal::BadRequest)?;
    let state = s.parts.store.state();
    let identity = match (state, s.parts.store.identity()) {
        // There is no identity to compare with.
        (BoardState::Factory, _) => return Err(Refusal::BoardFrozen),
        // A new board has none yet, a wiped one may still read its old one: neither counts, the board id is all zero.
        (BoardState::AwaitProvisioning, _) => Identity { board_id: [0; 32], admin_hash: [0; 32], rdp_level: 0, generation: 0, a_hw: 0 },
        (_, Some(identity)) => *identity,
        (_, None) => return Err(Refusal::BoardFrozen),
    };
    let nonce_at = s.nonces[..s.nonce_len].iter().position(|n| *n == admin.nonce).ok_or(Refusal::BadNonce)?;
    if admin.board_id != identity.board_id {
        return Err(Refusal::BadAuthorization);
    }
    match (state, &admin.act) {
        (BoardState::AwaitProvisioning, wire::Act::Provision { .. }) | (BoardState::Frozen(_), wire::Act::Wipe { .. }) => {}
        (BoardState::AwaitProvisioning, _) => return Err(Refusal::NotProvisioned),
        (BoardState::Frozen(_), _) => return Err(Refusal::BoardFrozen),
        _ => {}
    }
    // The identity's admin; Provision names its own, which must be the one the last wipe named.
    let hash = match &admin.act {
        wire::Act::Provision { admin_hash, .. } => {
            if s.parts.store.next_admin().is_some_and(|next| next != *admin_hash) {
                return Err(Refusal::BadAuthorization);
            }
            *admin_hash
        }
        _ => identity.admin_hash,
    };
    if !s.parts.admin.verify(&hash, admin.signed, admin.authorization) {
        return Err(Refusal::BadAuthorization);
    }
    // §5.1, the time rule: an order withheld until a later one was taken is dead. An equal time passes. The nonce stays.
    if admin.signed_at < s.last_order {
        return Err(Refusal::OldOrder);
    }
    // An act the store would refuse because of pacing: Busy before the nonce is dropped, so the same bytes work after the wait.
    // Provision and wipe are not paced.
    if s.parts.store.pacing().1 > 0 && !matches!(admin.act, wire::Act::Provision { .. } | wire::Act::Wipe { .. }) {
        return Err(Refusal::Busy);
    }
    // One step, before the act and whatever its outcome.
    s.drop_nonce(nonce_at);
    s.last_order = admin.signed_at;
    act(s, admin.act, admin.signed_at, &identity)
}

/// The acts. A store's `Value` is `ActRefused` here.
fn act<P: Platform>(s: &mut Signer<P>, act: wire::Act, signed_at: u64, identity: &Identity) -> Result<usize, Refusal> {
    match act {
        wire::Act::Provision { board_id, admin_hash, genesis } => {
            if !matches!(s.parts.store.state(), BoardState::AwaitProvisioning) {
                return Err(Refusal::ActRefused);
            }
            let mut schedule = Schedule { entries: [None; MAX_FORKS] };
            schedule.entries[0] = Some(genesis);
            if !s.parts.duties.schedule_ok(&schedule) {
                return Err(Refusal::ActRefused);
            }
            let board = BoardRecord { tombstones: [None; K_TOMB], schedule, ceilings: [0; K_MAX] };
            // The RDP level, the generation and the high-water mark are the store's to set (§4, §6.6).
            let identity = Identity { board_id, admin_hash, rdp_level: 0, generation: 0, a_hw: 0 };
            s.parts.store.provision(&identity, &[], &board).map_err(|e| errors::of(e, true))?;
        }
        wire::Act::ImportTestKey { key, b, range, pubkey, vrf_root, seed, vrf_seed, network, path, ceiling, fee, cold } => {
            import(s, key, b, range, pubkey, vrf_root, seed, vrf_seed, network, &path, ceiling, fee, cold, signed_at, identity)?;
        }
        // §7.1: the whole order or nothing. A ceiling may stay as it is, but not fall; `s_in` says
        // that the slot still holds the key the order was signed for.
        wire::Act::Extend { entries } => {
            // One copy of the board record, the one that is written: it is about 6 KB.
            let now = s.board()?;
            let mut next = *now;
            for (key, (ceiling, entry)) in (0..).zip(next.ceilings.iter_mut().zip(entries)) {
                let Some(wire::Extension { s_in, epoch }) = entry else { continue };
                let signs = s.parts.store.key(key).is_some_and(|k| matches!(k.phase, Phase::Active | Phase::FrozenAnomaly));
                if !signs || s_in != now.s_in(key) || epoch < *ceiling {
                    return Err(Refusal::ActRefused);
                }
                *ceiling = epoch;
            }
            s.parts.store.commit_board(&next).map_err(|e| errors::of(e, true))?;
        }
        wire::Act::AddFork { entry, before } => {
            let board = s.board()?;
            if before != s.schedule_hash(&board.schedule) {
                return Err(Refusal::ActRefused);
            }
            let mut next = *board;
            let free = next.schedule.entries.iter_mut().find(|e| e.is_none()).ok_or(Refusal::ActRefused)?;
            *free = Some(entry);
            reschedule(s, &next)?;
        }
        wire::Act::Unfreeze { key } => unfreeze(s, key)?,
        wire::Act::SetFee { key, s_in, address } => set_fee(s, key, s_in, address, signed_at)?,
        wire::Act::Recover { key, s_in, c_max, fee } => recover(s, key, s_in, c_max, fee, signed_at)?,
        wire::Act::Release { pubkey_hash, s_in } => release(s, pubkey_hash, s_in)?,
        wire::Act::Raise { key, s_in, epoch } => raise(s, key, s_in, epoch)?,
        wire::Act::Pop { key, s_in, chain_id, bls, leaf, path } => pop::order(s, key, s_in, chain_id, bls, leaf, path)?,
        wire::Act::Wipe { next_admin } => {
            // The nonces and the last order's time go together, before the wipe and whatever its outcome: a wipe can
            // succeed and its answer get lost.
            (s.nonces, s.nonce_len, s.last_order) = ([[0; 32]; NONCES], 0, 0);
            s.job = None;
            s.parts.store.wipe(&next_admin).map_err(|e| errors::of(e, true))?;
            // The rest of the RAM state.
            s.keys.iter_mut().for_each(|ram| *ram = KeyRam::EMPTY);
        }
    }
    Ok(0)
}

/// A schedule change, from the board's schedule to `next`'s. Once it is committed every key's level is brought to
/// now under the old `E_min`, read before the commit, so that the new rate holds from the commit on and not backwards
/// (§5.1).
fn reschedule<P: Platform>(s: &mut Signer<P>, next: &BoardRecord) -> Result<(), Refusal> {
    let now = &s.board()?.schedule;
    if !s.parts.duties.schedule_step_ok(now, &next.schedule) {
        return Err(Refusal::ActRefused);
    }
    let e_min = s.parts.duties.e_min_ms(now);
    s.parts.store.commit_board(next).map_err(|e| errors::of(e, true))?;
    for ram in &mut s.keys {
        (ram.level, ram.at) = (level(s.now, ram, e_min), ram.at.max(s.now));
    }
    Ok(())
}

/// One commit, no token: the pending anomalies are counted, the base moves to the sum, the key is active again.
fn unfreeze<P: Platform>(s: &mut Signer<P>, key: KeyId) -> Result<(), Refusal> {
    let slot = s.slot(key)?;
    let mut next = *s.parts.store.key(key).ok_or(Refusal::UnknownKey)?;
    if next.phase != Phase::FrozenAnomaly {
        return Err(Refusal::ActRefused);
    }
    next.anomalies = s.keys[slot].goal;
    next.anomaly_base = next.anomalies;
    next.phase = Phase::Active;
    s.commit_key(slot, &mut next, 0, true)?;
    s.keys[slot].pending = 0;
    Ok(())
}

/// §7.1: the key's fee recipient from now on. Each refusal comes before the one commit, which charges no token:
/// it writes the address with the order's own signing time, marks an entry that is open used, and takes the pending
/// anomalies along (`anomaly::settle`), so that it doesn't forget them.
fn set_fee<P: Platform>(s: &mut Signer<P>, key: KeyId, s_in: u64, address: [u8; 20], signed_at: u64) -> Result<(), Refusal> {
    let slot = s.slot(key)?;
    let mut next = *s.parts.store.key(key).ok_or(Refusal::UnknownKey)?;
    // A retired or damaged key takes no order; a sleeping copy learns the address too.
    if matches!(next.phase, Phase::Retired | Phase::FrozenDamage) {
        return Err(Refusal::ActRefused);
    }
    // The slot holds another key than the one the order was signed for.
    if s.board()?.s_in(key) != s_in {
        return Err(Refusal::ActRefused);
    }
    // An older order that arrives late changes nothing.
    if signed_at <= next.fee_at {
        return Err(Refusal::ActRefused);
    }
    next.fee = Some(address);
    next.fee_at = signed_at;
    // Whatever was open when the address changed is used up: a preference of the old address must not finish.
    let open = next.in_flight.filter(|f| f.stage == Stage::Open);
    if let Some(f) = open {
        next.in_flight = Some(InFlight { stage: Stage::Used, ..f });
    }
    // While anomalies are pending the record is behind the RAM's goal: a commit of the bare record would forget them.
    anomaly::settle(s, slot, &mut next)?;
    if open.is_some() {
        s.keys[slot].context = None;
    }
    Ok(())
}

/// A public test key, in the clear: the test image only. `cold`: the copy sleeps (§5.3), with no ceiling, until
/// a `Recover` starts it.
fn import<P: Platform>(
    s: &mut Signer<P>,
    key: KeyId,
    b: u8,
    range: LeafRange,
    pubkey: PublicKey,
    vrf_root: VrfValue,
    seed: [u8; 32],
    vrf_seed: [u8; 32],
    network: Network,
    path: &[Node; H],
    ceiling: u64,
    fee: Option<wire::Fee>,
    cold: bool,
    signed_at: u64,
    identity: &Identity,
) -> Result<(), Refusal> {
    if !cfg!(feature = "test-image") {
        return Err(Refusal::ActRefused);
    }
    let store = &s.parts.store;
    if network.genesis_validators_root == MAINNET_GENESIS_VALIDATORS_ROOT {
        return Err(Refusal::WrongNetwork);
    }
    let free = usize::from(key) < K_MAX && store.key(key).is_none() && store.item(key).is_none();
    if !free || !(B_MIN..=B_MAX).contains(&b) || !range.fits(b) || (cold && ceiling != 0) {
        return Err(Refusal::ActRefused);
    }
    let (fee, fee_at) = fee_of(fee, signed_at)?;
    // §5.2: `P` is the seed's, and the range's first leaf climbs to the root with the act's path.
    let p = s.parts.lean.param(&seed, b);
    let leaf = s.parts.lean.leaf_from_seed(&seed, &p, range.lo);
    if p != pubkey.p || s.parts.lean.climb(&p, range.lo, &leaf, path) != pubkey.root {
        return Err(Refusal::ActRefused);
    }
    let mut prf = s.parts.lean.prf(&seed, b);
    let (vault, generation) = (&mut s.parts.vault, identity.generation);
    let mut sealed = |which, plain: &[u8; 32]| vault.seal(which, &pubkey, generation, plain).ok_or(Refusal::VaultFailed);
    let (sealed_seed, sealed_prf, sealed_vrf) = (sealed(Secret::Seed, &seed), sealed(Secret::Prf, &prf), sealed(Secret::Vrf, &vrf_seed));
    prf.fill(0);
    core::hint::black_box(&prf);
    let item = KeyItem { pubkey, b, range, vrf_root, network, sealed_seed: sealed_seed?, sealed_prf: sealed_prf?, sealed_vrf: sealed_vrf? };
    // §5.3: a sleeping copy has signed nothing, wherever its range starts: its first leaf is the store's to set when
    // the copy wakes.
    let mut record = KeyRecord::new(if cold { 0 } else { range.lo });
    if cold {
        record.phase = Phase::Cold;
    }
    (record.fee, record.fee_at) = (fee, fee_at);
    s.parts.store.commit_new_key(key, &item, &record, ceiling).map_err(|e| errors::of(e, true))?;
    s.fresh(usize::from(key));
    Ok(())
}

/// §10.2: a sleeping copy starts. Each refusal comes before the one commit, which gives no ceiling: the key signs
/// nothing until an `Extend` names its new `s_in`. The slot's RAM starts over once it is done.
fn recover<P: Platform>(s: &mut Signer<P>, key: KeyId, s_in: u64, c_max: u64, fee: Option<wire::Fee>, signed_at: u64) -> Result<(), Refusal> {
    let slot = s.slot(key)?;
    let stored = *s.parts.store.key(key).ok_or(Refusal::UnknownKey)?;
    if stored.phase != Phase::Cold || s.board()?.s_in(key) != s_in {
        return Err(Refusal::ActRefused);
    }
    let (fee, fee_at) = fee_of(fee, signed_at)?;
    let source = c_max.checked_add(1).ok_or(Refusal::ActRefused)?;
    let mut next = stored;
    next.phase = Phase::Active;
    next.recovered = true;
    next.bucket = u64::from(D) << 32;
    next.in_flight = None;
    next.last_m = [None; 5];
    lift_epochs(&mut next.marks, source).ok_or(Refusal::ActRefused)?;
    // An older or equal order changes nothing: the stored pair stays.
    if fee_at > stored.fee_at {
        (next.fee, next.fee_at) = (fee, fee_at);
    }
    let back = s.parts.store.commit_start(key, &next, 0).map_err(|e| errors::of(e, true))?;
    s.fresh(slot);
    // The copy keeps its anomalies, `F` or more freeze it: without them here `unfreeze` would pass too few.
    s.keys[slot].goal = back.anomalies;
    Ok(())
}

/// §6.2: a key's slot is emptied, in any phase, also when nothing in it reads: the tombstone names the slot. The
/// order names the key's hash and its `s_in`, so that it can't reach a later key in the slot. The slot's RAM is empty
/// once it is done; what could answer for the key, its cache and its context, goes before the commit already.
fn release<P: Platform>(s: &mut Signer<P>, pubkey_hash: [u8; 32], s_in: u64) -> Result<(), Refusal> {
    let slot = s
        .board()?
        .tombstones
        .iter()
        .flatten()
        .find(|t| t.pubkey_hash == pubkey_hash && t.slot.is_some() && t.s_in == s_in)
        .and_then(|t| t.slot);
    let slot = usize::from(slot.ok_or(Refusal::ActRefused)?);
    // As in `raise`: a commit can succeed and its answer get lost, and the slot is free for another key.
    (s.keys[slot].cache, s.keys[slot].context) = (None, None);
    if s.job.as_ref().is_some_and(|job| usize::from(job.key()) == slot) {
        s.job = None;
    }
    s.parts.store.release(&pubkey_hash).map_err(|e| errors::of(e, true))?;
    s.keys[slot] = KeyRam::EMPTY;
    Ok(())
}

/// §10.1: the two epoch marks as if `epoch` had been the last source and the last target, never lowered; the slot
/// marks stay. `None` where `epoch + 1` doesn't fit.
fn lift_epochs(marks: &mut Marks, epoch: u64) -> Option<()> {
    marks.att_source_min = marks.att_source_min.max(epoch);
    marks.att_target_next = marks.att_target_next.max(epoch.checked_add(1)?);
    Some(())
}

/// §10.1: the key's epoch marks rise to `epoch`, above the ceiling if need be; `next_leaf`, the ceiling and the
/// slot marks stay. The same commit ends whatever was begun, whether or not a mark moved: `Finish` repeats no duty
/// rule, nor does the same-message exception, so a vote begun here must not finish once the key may have voted
/// elsewhere.
fn raise<P: Platform>(s: &mut Signer<P>, key: KeyId, s_in: u64, epoch: u64) -> Result<(), Refusal> {
    let slot = s.slot(key)?;
    let mut next = *s.parts.store.key(key).ok_or(Refusal::UnknownKey)?;
    if matches!(next.phase, Phase::Retired | Phase::FrozenDamage) || s.board()?.s_in(key) != s_in {
        return Err(Refusal::ActRefused);
    }
    lift_epochs(&mut next.marks, epoch).ok_or(Refusal::ActRefused)?;
    // Before the commit, whatever its outcome: a commit can succeed and its answer get lost.
    (s.keys[slot].cache, s.keys[slot].context) = (None, None);
    if let Some(f) = next.in_flight.filter(|f| f.stage != Stage::Used) {
        next.in_flight = Some(InFlight { stage: Stage::Used, ..f });
    }
    next.last_m = [None; 5];
    anomaly::settle(s, slot, &mut next)?;
    Ok(())
}

/// §7.1: the fee recipient an import or a `Recover` brings: the address with the time of the order that last set it,
/// which is never 0 and never later than this order. Anything else is refused.
fn fee_of(fee: Option<wire::Fee>, signed_at: u64) -> Result<(Option<[u8; 20]>, u64), Refusal> {
    match fee {
        None => Ok((None, 0)),
        Some(fee) if fee.at != 0 && fee.at <= signed_at => Ok((Some(fee.address), fee.at)),
        Some(_) => Err(Refusal::ActRefused),
    }
}
