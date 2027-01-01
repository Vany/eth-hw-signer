//! The proof of possession (§5.4, ERC-8570): the 40-byte message, the occasional leaf, and the time before the fork.
use sha2::{Digest, Sha256};
use solo_api::records::{Network, Schedule};
use solo_api::{Message, PublicKey, OCCASIONAL_COUNT};

/// `keccak256("leanXMSS validator registration proof of possession v1")`.
const DOMAIN: [u8; 32] = [
    0xb9, 0x05, 0x2f, 0xef, 0x9c, 0x1d, 0x7b, 0xf1, 0x81, 0xbb, 0x4b, 0x7c, 0xc0, 0x35, 0x61, 0x19, 0x27, 0xd1, 0x63, 0x15,
    0xc9, 0x8e, 0xfa, 0x9c, 0xb0, 0xab, 0x1b, 0x20, 0xd9, 0xce, 0x53, 0x33,
];

/// `M = keccak256(DOMAIN | chain_id as 32 bytes big endian | bls | P | root) | 8 zero bytes`.
pub(crate) fn message(chain_id: u64, bls: &[u8; 48], pubkey: &PublicKey) -> Message {
    let mut chain = [0u8; 32];
    chain[24..].copy_from_slice(&chain_id.to_be_bytes());
    let mut input = [0u8; 32 + 32 + 48 + 20 + 20];
    input[..32].copy_from_slice(&DOMAIN);
    input[32..64].copy_from_slice(&chain);
    input[64..112].copy_from_slice(bls);
    input[112..132].copy_from_slice(&pubkey.p);
    input[132..].copy_from_slice(&pubkey.root);
    let hash = keccak256::hash(&input);
    let mut m = [0u8; 40];
    m[..32].copy_from_slice(&hash);
    m
}

/// SHA-256 of `m`'s 40 bytes as a big-endian number, modulo `OCCASIONAL_COUNT`.
fn start_of(m: &Message) -> u32 {
    let hash: [u8; 32] = Sha256::digest(m).into();
    hash.iter().fold(0u32, |acc, &b| ((u64::from(acc) << 8) | u64::from(b)) as u32 % OCCASIONAL_COUNT)
}

/// The first unused leaf of `[0, OCCASIONAL_COUNT)`, wrapping at the end; `None` if every leaf is in `history`.
pub(crate) fn occasional_leaf(m: &Message, history: &[u32]) -> Option<u32> {
    let start = start_of(m);
    (0..OCCASIONAL_COUNT).map(|offset| (start + offset) % OCCASIONAL_COUNT).find(|leaf| !history.contains(leaf))
}

/// `start(e)` of §5.1, ms: genesis time plus, over adjacent present entries, the first's epochs capped at `epoch`.
fn start_ms(network: &Network, schedule: &Schedule, epoch: u64) -> Option<u128> {
    let mut ms = u128::from(network.genesis_time).checked_mul(1000)?;
    let mut present = schedule.entries.iter().flatten();
    let mut current = present.next()?;
    for next in present {
        let until = next.epoch.min(epoch);
        if current.epoch < until {
            let spent = until.checked_sub(current.epoch)?;
            ms = ms.checked_add(u128::from(spent).checked_mul(u128::from(crate::schedule::epoch_ms(current)))?)?;
        }
        current = next;
    }
    Some(ms)
}

/// Whether `at_s` is strictly before the `pq` entry's start; true if the schedule has no `pq` entry.
pub(crate) fn before_pq(at_s: u64, network: &Network, schedule: &Schedule) -> bool {
    let Some(pq) = schedule.entries.iter().flatten().find(|e| e.pq) else { return true };
    let Some(start) = start_ms(network, schedule, pq.epoch) else { return false };
    u128::from(at_s).saturating_mul(1000) < start
}
