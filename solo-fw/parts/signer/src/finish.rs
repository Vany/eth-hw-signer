//! Finish. The counter is written down before the seed is unsealed, and from there the entry never opens again.
use super::*;

/// The steps of Finish, 1 to 10.
pub fn finish<P: Platform>(s: &mut Signer<P>, payload: &[u8], reply: &mut [u8; wire::MAX_REPLY]) -> Result<usize, Refusal> {
    let finish = wire::Finish::read(payload).ok_or(Refusal::BadRequest)?;
    let (slot, record, item) = gate::open(s, finish.key)?;
    let pk = item.pubkey;
    // 1: the last released signature.
    if let Some(cache) = s.keys[slot].cache.as_ref().filter(|cache| cache.e == finish.e) {
        if cache.m != finish.m {
            return Err(Refusal::WrongMessage);
        }
        if cache.c != finish.c {
            return Err(Refusal::NoOpenEntry);
        }
        return signed(reply, &cache.signature, cache.reveal.as_ref());
    }
    // 2, 3: the open entry at this leaf, with an R0, for this message.
    let f = record.in_flight.filter(|f| f.e == finish.e && f.stage == Stage::Open).ok_or(Refusal::NoOpenEntry)?;
    let r0 = f.r0.ok_or(Refusal::NoOpenEntry)?;
    if f.m != finish.m {
        return Err(Refusal::WrongMessage);
    }
    // 4: the path and the reveal are RAM; after a restart the same Begin brings them back.
    if !s.keys[slot].context.as_ref().is_some_and(|c| c.e == finish.e) {
        return Err(Refusal::BeginAgain);
    }
    // 5
    if finish.c >= Q {
        return Err(Refusal::CounterTooBig);
    }
    let Some(digits) = s.parts.lean.digits(&pk, f.e, &f.m, &r0, finish.c) else {
        return Err(anomaly::record(s, slot, Refusal::BadCounter));
    };
    // 6: commit 3. From here this entry never opens again, whatever happens.
    let c = finish.c;
    let written = InFlight { e: f.e, m: f.m, r0: Some(r0), stage: Stage::Committed { c } };
    let mut next = record;
    next.in_flight = Some(written);
    let back = s.commit_key(slot, &mut next, 0, false)?;
    let Some(f) = back.in_flight.filter(|f| f == &written) else { return Err(Refusal::CommitFailed) };
    // From here on `R0` and `c` are the ones the store gave back.
    let (Some(r0), Stage::Committed { c }) = (f.r0, f.stage) else { return Err(Refusal::CommitFailed) };
    let Some(ctx) = s.keys[slot].context.take() else { return Err(Refusal::CommitFailed) };
    let signature = sign::open_signature(s, &item, f.e, &f.m, &r0, c, digits, ctx.leaf, &ctx.path)
        .map_err(|r| if r == Refusal::SelfCheckFailed { anomaly::record(s, slot, r) } else { r })?;
    let cache = s.keys[slot].cache.insert(Cache { e: f.e, m: f.m, c, signature, reveal: ctx.reveal });
    signed(reply, &cache.signature, cache.reveal.as_ref())
}
