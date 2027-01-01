//! The proof of possession: the admin order writes the occasional leaf down, then `POP` searches and signs.
use super::*;

/// One job for the whole board: RAM only, gone at a restart.
#[derive(Clone, Copy)]
pub enum Job {
    Search { key: KeyId, e: u32, m: Message, r0: Node, leaf: Node, path: [Node; H], c: u32 },
    Done { key: KeyId, e: u32, m: Message, signature: [u8; SIG_LEN] },
}

impl Job {
    pub fn key(&self) -> KeyId {
        match *self {
            Job::Search { key, .. } | Job::Done { key, .. } => key,
        }
    }
    fn leaf_and_m(&self) -> (u32, Message) {
        match *self {
            Job::Search { e, m, .. } | Job::Done { e, m, .. } => (e, m),
        }
    }
}

/// The job is valid only while this key's in-flight entry is `{e, M, None, Used}` with the job's own `e` and `M`.
pub fn valid<P: Platform>(s: &Signer<P>, job: &Job) -> bool {
    let (e, m) = job.leaf_and_m();
    s.parts.store.key(job.key()).and_then(|r| r.in_flight).is_some_and(|f| {
        f.e == e && f.m == m && f.r0.is_none() && f.stage == Stage::Used
    })
}

fn history(record: &KeyRecord) -> &[u32] {
    &record.occasional[..usize::from(record.occasional_len.min(4))]
}

/// Step 4 of the order, and again in `POP` while it searches: `last_order` below the `pq` start, or no `pq` entry.
fn before_fork<P: Platform>(s: &Signer<P>, item: &KeyItem) -> Result<(), Refusal> {
    let board = s.board()?;
    s.parts.duties.before_pq(s.last_order, &item.network, &board.schedule).then_some(()).ok_or(Refusal::ActRefused)
}

fn working(reply: &mut [u8; wire::MAX_REPLY], e: u32, m: &Message) -> Result<usize, Refusal> {
    write_reply(reply, &[&[wire::WORKING], &e.to_be_bytes(), m])
}

fn signed_pop(reply: &mut [u8; wire::MAX_REPLY], signature: &[u8; SIG_LEN]) -> Result<usize, Refusal> {
    write_reply(reply, &[&[wire::SIGNED], signature])
}

/// Act 12. All refusals before the commit write nothing. The reply is empty: the leaf is written down, R0 is in RAM.
pub fn order<P: Platform>(
    s: &mut Signer<P>,
    key: KeyId,
    s_in: u64,
    chain_id: u64,
    bls: [u8; 48],
    leaf: Node,
    path: [Node; H],
) -> Result<(), Refusal> {
    let (slot, record, item) = gate::open(s, key)?;
    if s.board()?.s_in(key) != s_in || record.recovered {
        return Err(Refusal::ActRefused);
    }
    if chain_id != item.network.chain_id {
        return Err(Refusal::WrongNetwork);
    }
    before_fork(s, &item)?;
    let m = s.parts.duties.pop_message(chain_id, &bls, &item.pubkey);
    if s.job.as_ref().is_some_and(|job| job.key() == key && job.leaf_and_m().1 == m && valid(s, job)) {
        return Ok(());
    }
    let e = s.parts.duties.occasional_leaf(&m, history(&record)).ok_or(Refusal::LeavesUsedUp)?;
    if record.occasional_len >= 4 {
        return Err(Refusal::LeavesUsedUp);
    }
    if s.parts.lean.climb(&item.pubkey.p, e, &leaf, &path) != item.pubkey.root {
        return Err(Refusal::WrongPath);
    }
    s.need_token(slot)?;
    commit_leaf(s, slot, record, e, m)?;
    s.job = None;
    s.keys[slot].context = None;
    let r0 = r0_of(s, slot, &item, &m, e)?;
    s.job = Some(Job::Search { key, e, m, r0, leaf, path, c: 0 });
    Ok(())
}

fn commit_leaf<P: Platform>(s: &mut Signer<P>, slot: usize, record: KeyRecord, e: u32, m: Message) -> Result<(), Refusal> {
    let mut next = record;
    let len = usize::from(record.occasional_len);
    next.occasional[len] = e;
    next.occasional_len = record.occasional_len + 1;
    next.in_flight = Some(InFlight { e, m, r0: None, stage: Stage::Used });
    let written = next.in_flight;
    let back = s.commit_key(slot, &mut next, 1, true)?;
    if back.in_flight != written || back.occasional_len != next.occasional_len || back.occasional != next.occasional {
        return Err(Refusal::CommitFailed);
    }
    Ok(())
}

fn r0_of<P: Platform>(s: &mut Signer<P>, slot: usize, item: &KeyItem, m: &Message, e: u32) -> Result<Node, Refusal> {
    let mut r0 = None;
    let (lean, prf_item) = (&s.parts.lean, item);
    unseal(s, prf_item, Secret::Prf, &mut |prf| {
        r0 = lean.r0(prf, &prf_item.pubkey.p, m, e);
    })?;
    r0.ok_or_else(|| anomaly::record(s, slot, Refusal::SelfCheckFailed))
}

/// Command 9. At most `SLICE` trials; the host asks again until `SIGNED`.
pub fn pop<P: Platform>(s: &mut Signer<P>, payload: &[u8], reply: &mut [u8; wire::MAX_REPLY]) -> Result<usize, Refusal> {
    let mut r = wire::Reader(payload);
    let (Some(key), Some(())) = (r.u8(), r.end()) else { return Err(Refusal::BadRequest) };
    let (slot, _record, item) = gate::open(s, key)?;
    match s.job.as_ref() {
        Some(job) if job.key() != key => return Err(Refusal::NoOpenEntry),
        Some(job) if !valid(s, job) => {
            s.job = None;
            return Err(Refusal::NoOpenEntry);
        }
        None => return Err(Refusal::NoOpenEntry),
        Some(_) => {}
    }
    if let Some(Job::Done { signature, .. }) = s.job {
        return signed_pop(reply, &signature);
    }
    if before_fork(s, &item).is_err() {
        s.job = None;
        return Err(Refusal::ActRefused);
    }
    search(s, slot, &item, reply)
}

fn search<P: Platform>(s: &mut Signer<P>, slot: usize, item: &KeyItem, reply: &mut [u8; wire::MAX_REPLY]) -> Result<usize, Refusal> {
    let Some(Job::Search { key, e, m, r0, leaf, path, mut c }) = s.job else { return Err(Refusal::NoOpenEntry) };
    let pk = item.pubkey;
    let mut hit = None;
    for _ in 0..SLICE {
        if c >= Q {
            break;
        }
        if let Some(digits) = s.parts.lean.digits(&pk, e, &m, &r0, c) {
            hit = Some((c, digits));
            break;
        }
        c += 1;
    }
    let Some((found, digits)) = hit else {
        if c >= Q {
            s.job = None;
            return Err(Refusal::SelfCheckFailed);
        }
        s.job = Some(Job::Search { key, e, m, r0, leaf, path, c });
        return working(reply, e, &m);
    };
    if !s.job.as_ref().is_some_and(|job| valid(s, job) && job.leaf_and_m() == (e, m)) {
        s.job = None;
        return Err(Refusal::NoOpenEntry);
    }
    s.job = None;
    let signature = sign::open_signature(s, item, e, &m, &r0, found, digits, leaf, &path)
        .map_err(|r| if r == Refusal::SelfCheckFailed { anomaly::record(s, slot, r) } else { r })?;
    s.job = Some(Job::Done { key, e, m, signature });
    signed_pop(reply, &signature)
}
