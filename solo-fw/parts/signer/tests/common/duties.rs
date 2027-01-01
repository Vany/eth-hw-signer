//! Duties. A body is `claim numbers LE | 32 free bytes`; the epoch is the target, or the slot's by the schedule
//! (32 per epoch until a fork says otherwise); `M` is
//! SHAKE256 of kind, body, network, the fork version at the duty's epoch and the reveal if there is one, read to 32
//! bytes and 8 zeros. The reveal is made from the seed and the slot, and is wrong if the body's last byte is 0xFF.
//! A preference's fee recipient is `[0xEE; 20]` when its body's last byte is 0xEE, else `FEE`.
//!
//! An envelope body is 292 bytes, as the wire's. Bytes 0..8 are the slot; byte 8 is the free byte of the block body
//! the header stands for: tests sign a block at slot S with `body(&[S], tag)`, so the envelope for that block has
//! this byte = tag. Bytes 112..132 are the fee recipient: `[0xEE; 20]` when byte 291 is 0xEE, else `FEE`. The whole
//! body goes into the envelope's `M`. The block message is the double's `M` of kind Block with `body(&[slot], tag)`
//! and that block's reveal, which is the `M` stored when the block was signed.
use super::*;
use keccak256::shake256;
use solo_api::records::*;
use solo_api::seams::{Claim, Duty, DutyKind};
use solo_api::*;

pub const SLOTS_PER_EPOCH: u32 = 32;
/// `slot_ms * slots_per_epoch` of the default schedule.
pub const E_MIN: u64 = 12_000 * SLOTS_PER_EPOCH as u64;
pub const CEILING: u64 = 1 << 40;
const FREE: usize = 32;
/// The fee recipient of every preference but the one whose body ends in 0xEE.
pub const FEE: [u8; 20] = [0xFE; 20];

/// The genesis entry: the network switches to leanXMSS at genesis.
pub fn genesis() -> ForkEntry {
    ForkEntry { epoch: 0, version: [0, 0, 0, 1], slot_ms: 12_000, slots_per_epoch: SLOTS_PER_EPOCH, pq: true }
}

/// The schedule every test starts with: the genesis entry alone.
pub fn schedule() -> Schedule {
    Schedule { entries: [Some(genesis()), None, None, None, None, None, None, None, None, None, None, None, None, None, None, None] }
}

/// The entry the duty's epoch is in.
pub fn version_at(schedule: &Schedule, epoch: u64) -> [u8; 4] {
    schedule.entries.iter().flatten().filter(|e| e.epoch <= epoch).next_back().map_or([0; 4], |e| e.version)
}

/// The schedule's hash (§5.1), by hand: SHAKE256 over the first `n` entries, each as `wire::write_fork` writes it.
/// What a test expects of the double's `schedule_hash`, and of an `AddFork`'s `before`.
pub fn fork_hash(entries: &[ForkEntry]) -> [u8; 32] {
    let mut bytes = [0u8; MAX_FORKS * wire::FORK_LEN];
    let len = {
        let mut w = wire::Writer::new(&mut bytes);
        entries.iter().for_each(|e| {
            wire::write_fork(e, &mut w);
        });
        w.len
    };
    let mut hash = [0u8; 32];
    shake256(&[&bytes[..len]], &mut hash);
    hash
}

/// The entries of `schedule`, in order.
pub fn forks(schedule: &Schedule) -> Vec<ForkEntry> {
    schedule.entries.iter().flatten().copied().collect()
}

/// The VRF root of a key: from the VRF seed alone, so that it is sealed once per key.
pub fn vrf_root(vrf_seed: &[u8; 32]) -> VrfValue {
    let mut out = [0u8; 40];
    shake256(&[b"solo vrf root", vrf_seed], &mut out);
    out
}

/// The reveal of `slot`: the slot's secret, then 32 arbitrary siblings.
pub fn reveal_of(vrf_seed: &[u8; 32], slot: u64) -> VrfProof {
    core::array::from_fn(|i| {
        let mut out = [0u8; 40];
        let tag: &[u8] = if i == 0 { b"solo vrf slot" } else { b"solo vrf sibling" };
        shake256(&[tag, vrf_seed, &slot.to_be_bytes(), &[i as u8]], &mut out);
        out
    })
}

/// The leanXMSS steps' double.
pub struct Duties {
    events: Events,
}

impl Duties {
    pub fn new(events: Events) -> Self {
        Self { events }
    }
}

/// A request body: the claim's numbers little endian, then 32 bytes the test chooses.
pub fn body(numbers: &[u64], free: u8) -> Vec<u8> {
    let mut body = numbers.iter().flat_map(|n| n.to_le_bytes()).collect::<Vec<u8>>();
    body.extend_from_slice(&(free as u32).to_be_bytes());
    body.extend_from_slice(&[free; FREE - 4]);
    body
}

/// An envelope for the block `body(&[slot], tag)`: `extra` distinguishes envelopes; `other_fee` pays `[0xEE; 20]`.
pub fn envelope_body(slot: u64, tag: u8, extra: u8, other_fee: bool) -> Vec<u8> {
    let mut body = vec![0u8; 292];
    body[..8].copy_from_slice(&slot.to_le_bytes());
    body[8] = tag;
    body[132] = extra;
    if other_fee {
        body[112..132].fill(0xEE);
        body[291] = 0xEE;
    }
    body
}

/// The claim of a body: the numbers it starts with.
fn numbers(kind: DutyKind, body: &[u8]) -> Option<Vec<u64>> {
    if kind == DutyKind::PayloadEnvelope {
        return (body.len() == 292).then(|| vec![u64::from_le_bytes(body[..8].try_into().expect("8 bytes"))]);
    }
    let n = match kind {
        DutyKind::Attestation => 2,
        _ => 1,
    };
    (body.len() == n * 8 + FREE).then(|| (0..n).map(|i| u64::from_le_bytes(body[i * 8..i * 8 + 8].try_into().expect("8 bytes"))).collect())
}

/// §5.1: the entry's epoch is long enough.
fn legal(e: &ForkEntry) -> bool {
    u64::from(e.slot_ms) * u64::from(e.slots_per_epoch) >= E_FLOOR_MS
}

/// The entries of a schedule, and whether nothing but empty slots follow them.
fn leading(schedule: &Schedule) -> (&[Option<ForkEntry>], bool) {
    let n = schedule.entries.iter().take_while(|e| e.is_some()).count();
    (&schedule.entries[..n], schedule.entries[n..].iter().all(Option::is_none))
}

/// §5.1: `next` is `now` plus one legal change: one entry appended, whose epoch is above the last one's and never
/// `u64::MAX`, whose version no earlier entry has. Epochs never fall.
fn step(now: &Schedule, next: &Schedule) -> bool {
    let (now, whole_now) = leading(now);
    let (next, whole_next) = leading(next);
    if !whole_now || !whole_next {
        return false;
    }
    let (n, m) = (now.len(), next.len());
    m == n + 1
        && now == &next[..n]
        && next[n].is_some_and(|e| {
            legal(&e)
                && e.epoch != u64::MAX
                && next[..n].iter().flatten().all(|last| last.epoch < e.epoch && last.version != e.version)
                && !(e.pq && now.iter().flatten().any(|l| l.pq))
        })
}

/// The epoch of `slot` by the schedule (§5.1): an entry's lengths hold from its first slot to the next entry's.
fn epoch_of(schedule: &Schedule, slot: u64) -> Option<u64> {
    let mut entries = schedule.entries.iter().flatten();
    let first = entries.next()?;
    let (mut epoch, mut first_slot, mut spe) = (first.epoch, 0u64, u64::from(first.slots_per_epoch));
    for next in entries {
        if epoch.checked_add(slot.checked_sub(first_slot)?.checked_div(spe)?)? < next.epoch {
            break;
        }
        first_slot = first_slot.checked_add(next.epoch.checked_sub(epoch)?.checked_mul(spe)?)?;
        (epoch, spe) = (next.epoch, u64::from(next.slots_per_epoch));
    }
    epoch.checked_add(slot.checked_sub(first_slot)?.checked_div(spe)?)
}

impl solo_api::seams::Duties for Duties {
    fn parse<'a>(&self, kind: u8, body: &'a [u8], schedule: &Schedule) -> Result<Duty<'a>, Refusal> {
        self.events.log("parse");
        let kind = match kind {
            0 => DutyKind::Attestation,
            1 => DutyKind::Block,
            2 => DutyKind::ProposerPreferences,
            3 => DutyKind::PayloadAttestation,
            4 => DutyKind::PayloadEnvelope,
            _ => return Err(Refusal::UnknownDuty),
        };
        let numbers = numbers(kind, body).ok_or(Refusal::BadRequest)?;
        let (claim, epoch) = match kind {
            DutyKind::Attestation => {
                let [source, target] = [numbers[0], numbers[1]];
                if source > target {
                    return Err(Refusal::BadRequest);
                }
                (Claim::Attestation { source, target }, Some(target))
            }
            DutyKind::Block => (Claim::Block { slot: numbers[0] }, epoch_of(schedule, numbers[0])),
            DutyKind::ProposerPreferences => {
                let fee_recipient = if body.last() == Some(&0xEE) { [0xEE; 20] } else { FEE };
                (Claim::ProposerPreferences { slot: numbers[0], fee_recipient }, epoch_of(schedule, numbers[0]))
            }
            DutyKind::PayloadAttestation => (Claim::PayloadAttestation { slot: numbers[0] }, epoch_of(schedule, numbers[0])),
            DutyKind::PayloadEnvelope => {
                let fee_recipient = if body.get(291) == Some(&0xEE) { [0xEE; 20] } else { FEE };
                (Claim::PayloadEnvelope { slot: numbers[0], fee_recipient }, epoch_of(schedule, numbers[0]))
            }
        };
        // A slot above every epoch the schedule's lengths can name is a bad request.
        let epoch = epoch.ok_or(Refusal::BadRequest)?;
        let pq = schedule.entries.iter().flatten().find(|e| e.pq).ok_or(Refusal::BadRequest)?;
        if epoch < pq.epoch {
            return Err(Refusal::BeforeFork);
        }
        Ok(Duty { kind, claim, epoch, body })
    }

    fn reveal(&self, seed: &[u8; 32], duty: &Duty, vrf_root: &VrfValue, out: &mut VrfProof) -> bool {
        self.events.log("reveal");
        let Claim::Block { slot } = duty.claim else { panic!("only a block has a reveal") };
        *out = reveal_of(seed, slot);
        let ok = super::duties::vrf_root(seed) == *vrf_root && duty.body.last() != Some(&0xFF);
        if !ok {
            out.fill([0; 40]);
        }
        ok
    }

    fn message(&self, duty: &Duty, reveal: Option<&VrfProof>, network: &Network, schedule: &Schedule) -> Message {
        self.events.log("message");
        // The real one would sign zeros for a missing reveal: the double refuses to go on.
        assert_eq!(reveal.is_some(), duty.kind == DutyKind::Block, "the reveal is Some exactly for a block");
        let version = version_at(schedule, duty.epoch);
        let mut input = vec![duty.kind as u8];
        input.extend_from_slice(duty.body);
        input.extend_from_slice(&network.genesis_validators_root);
        input.extend_from_slice(&network.chain_id.to_be_bytes());
        input.extend_from_slice(&network.genesis_time.to_be_bytes());
        input.extend_from_slice(&version);
        if let Some(reveal) = reveal {
            input.extend_from_slice(reveal.as_flattened());
        }
        let mut m = [0u8; 40];
        shake256(&[&input], &mut m[..32]);
        m
    }

    fn e_min_ms(&self, schedule: &Schedule) -> u64 {
        schedule.entries.iter().flatten().map(|e| u64::from(e.slot_ms) * u64::from(e.slots_per_epoch)).min().unwrap_or(0)
    }

    fn schedule_step_ok(&self, now: &Schedule, next: &Schedule) -> bool {
        step(now, next)
    }

    fn schedule_ok(&self, schedule: &Schedule) -> bool {
        let (entries, whole) = leading(schedule);
        let of = |n: usize| Schedule { entries: core::array::from_fn(|i| (i < n).then_some(entries[i]).flatten()) };
        whole && entries.first().copied().flatten().is_some_and(|e| e.epoch == 0) && (1..entries.len()).all(|n| step(&of(n), &of(n + 1)))
    }

    /// Over the entries as `wire::write_fork` lays them out, written out here field by field.
    fn schedule_hash(&self, schedule: &Schedule, n: usize) -> [u8; 32] {
        self.events.log("schedule_hash");
        let mut bytes = Vec::new();
        schedule.entries.iter().take(n).flatten().for_each(|e| {
            bytes.extend_from_slice(&e.epoch.to_be_bytes());
            bytes.extend_from_slice(&e.version);
            bytes.extend_from_slice(&e.slot_ms.to_be_bytes());
            bytes.extend_from_slice(&e.slots_per_epoch.to_be_bytes());
            bytes.push(u8::from(e.pq));
        });
        let mut hash = [0u8; 32];
        shake256(&[&bytes], &mut hash);
        hash
    }

    fn envelope_block_message(&self, duty: &Duty, network: &Network, schedule: &Schedule) -> Option<Message> {
        if duty.kind != DutyKind::PayloadEnvelope || duty.body.len() != 292 {
            return None;
        }
        let slot = u64::from_le_bytes(duty.body[..8].try_into().ok()?);
        let tag = *duty.body.get(8)?;
        let block = body(&[slot], tag);
        // Same bytes as `message` of kind Block with this reveal: tests of key 0 use `vrf_seed` `[100; 32]`.
        let reveal = reveal_of(&[100; 32], slot);
        let version = version_at(schedule, duty.epoch);
        let mut input = vec![DutyKind::Block as u8];
        input.extend_from_slice(&block);
        input.extend_from_slice(&network.genesis_validators_root);
        input.extend_from_slice(&network.chain_id.to_be_bytes());
        input.extend_from_slice(&network.genesis_time.to_be_bytes());
        input.extend_from_slice(&version);
        input.extend_from_slice(reveal.as_flattened());
        let mut m = [0u8; 40];
        shake256(&[&input], &mut m[..32]);
        Some(m)
    }

    fn pop_message(&self, chain_id: u64, bls: &[u8; 48], pubkey: &PublicKey) -> Message {
        solo_duty::IzarDuties.pop_message(chain_id, bls, pubkey)
    }

    fn occasional_leaf(&self, m: &Message, history: &[u32]) -> Option<u32> {
        solo_duty::IzarDuties.occasional_leaf(m, history)
    }

    fn before_pq(&self, at_s: u64, network: &Network, schedule: &Schedule) -> bool {
        solo_duty::IzarDuties.before_pq(at_s, network, schedule)
    }
}

/// A BLS pubkey whose next `need` occasional leaves, from an empty history, lie in `0..TREE_LEAVES`.
pub fn bls_in_block(pubkey: &PublicKey, need: u32) -> [u8; 48] {
    use solo_api::seams::Duties;
    for n in 0..2_000_000u32 {
        let mut bls = [0u8; 48];
        bls[44..].copy_from_slice(&n.to_be_bytes());
        let m = solo_duty::IzarDuties.pop_message(NETWORK.chain_id, &bls, pubkey);
        let mut history = Vec::new();
        let mut ok = true;
        for _ in 0..need {
            match solo_duty::IzarDuties.occasional_leaf(&m, &history) {
                Some(e) if e < TREE_LEAVES => history.push(e),
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return bls;
        }
    }
    panic!("no BLS key whose occasional leaves lie in 0..64");
}

/// Another BLS pubkey whose next occasional leaf, given `history`, lies in `0..TREE_LEAVES`.
pub fn other_bls(pubkey: &PublicKey, history: &[u32], skip: [u8; 48]) -> [u8; 48] {
    use solo_api::seams::Duties;
    for n in 0..2_000_000u32 {
        let mut bls = [0u8; 48];
        bls[44..].copy_from_slice(&n.to_be_bytes());
        if bls == skip {
            continue;
        }
        let m = solo_duty::IzarDuties.pop_message(NETWORK.chain_id, &bls, pubkey);
        if solo_duty::IzarDuties.occasional_leaf(&m, history).is_some_and(|e| e < TREE_LEAVES) {
            return bls;
        }
    }
    panic!("no other BLS key whose next occasional leaf lies in 0..64");
}
