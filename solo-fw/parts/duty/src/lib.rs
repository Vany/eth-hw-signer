//! From a consensus message to the 40 bytes the board signs (SOLO §5.1, §7.1, §8): pure functions, no state, no heap.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod message;
mod parse;
mod pop;
mod reveal;
mod schedule;

use solo_api::records::{Network, Schedule};
use solo_api::seams::{Duty, Duties};
use solo_api::{Message, PublicKey, Refusal, VrfProof, VrfValue};

/// The duty rules of Izar, stateless.
pub struct IzarDuties;

impl Duties for IzarDuties {
    fn parse<'a>(&self, kind: u8, body: &'a [u8], schedule: &Schedule) -> Result<Duty<'a>, Refusal> {
        parse::parse(kind, body, schedule)
    }

    fn reveal(&self, seed: &[u8; 32], duty: &Duty, vrf_root: &VrfValue, out: &mut VrfProof) -> bool {
        reveal::reveal(seed, duty, vrf_root, out)
    }

    fn message(&self, duty: &Duty, reveal: Option<&VrfProof>, network: &Network, schedule: &Schedule) -> Message {
        message::message(duty, reveal, network, schedule)
    }

    fn e_min_ms(&self, schedule: &Schedule) -> u64 {
        schedule::e_min_ms(schedule)
    }

    fn schedule_step_ok(&self, now: &Schedule, next: &Schedule) -> bool {
        schedule::step_ok(now, next)
    }

    fn schedule_ok(&self, schedule: &Schedule) -> bool {
        schedule::ok(schedule)
    }

    fn schedule_hash(&self, schedule: &Schedule, n: usize) -> [u8; 32] {
        schedule::hash(schedule, n)
    }

    fn envelope_block_message(&self, duty: &Duty, network: &Network, schedule: &Schedule) -> Option<Message> {
        message::envelope_block_message(duty, network, schedule)
    }

    fn pop_message(&self, chain_id: u64, bls: &[u8; 48], pubkey: &PublicKey) -> Message {
        pop::message(chain_id, bls, pubkey)
    }

    fn occasional_leaf(&self, m: &Message, history: &[u32]) -> Option<u32> {
        pop::occasional_leaf(m, history)
    }

    fn before_pq(&self, at_s: u64, network: &Network, schedule: &Schedule) -> bool {
        pop::before_pq(at_s, network, schedule)
    }
}

/// The finished 112-byte header of a block: slot, proposer, parent, the state root (§8), body root.
pub use message::block_header;
/// The epoch of `slot` under `schedule` (§5.1).
pub use schedule::epoch_of;
