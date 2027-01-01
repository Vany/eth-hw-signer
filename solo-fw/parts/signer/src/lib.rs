//! Begin, Finish and the board's rules (SOLO 6.1, 6.3, 6.4, 7): which leaf signs, written down before any secret is
//! touched. No crypto, flash or SSZ of its own: those come through the traits of `solo_api::seams`.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use solo_api::records::*;
use solo_api::seams::*;
use solo_api::{wire, *};

mod admin;
mod anomaly;
mod begin;
mod errors;
mod finish;
mod gate;
mod pop;
mod sign;
mod status;

/// What the board brings; the tests bring doubles.
pub trait Platform {
    type Store: Store;
    type Lean: Lean;
    type Duties: Duties;
    type Vault: Vault;
    type Admin: AdminCheck;
    type Tick: Tick;
    type Entropy: Entropy;
}

pub struct Parts<P: Platform> {
    pub store: P::Store,
    pub lean: P::Lean,
    pub duties: P::Duties,
    pub vault: P::Vault,
    pub admin: P::Admin,
    pub tick: P::Tick,
    pub entropy: P::Entropy,
}

/// RAM per key, lost at restart (§6.4, §7.3): the bucket, the pending anomalies and what an open entry needs.
struct KeyRam {
    /// Tokens in units of 2^-32 token.
    level: u64,
    at: u64,
    /// Anomalies found but not written.
    pending: u32,
    /// The `anomalies` value this RAM wants stored, the pending ones included: a commit repeated after a lost answer
    /// writes the same number, so a written one is never counted twice (§7.4).
    goal: u32,
    cap_refusals: u32,
    context: Option<Context>,
    cache: Option<Cache>,
}

impl KeyRam {
    /// No key: an empty bucket, nothing pending.
    const EMPTY: Self = Self { level: 0, at: 0, pending: 0, goal: 0, cap_refusals: 0, context: None, cache: None };
}

/// A block's reveal, wiped wherever it is dropped: until its signature is out, its slot's VRF value is a secret (§7.3).
struct Reveal(VrfProof);

impl Drop for Reveal {
    fn drop(&mut self) {
        self.0.as_flattened_mut().fill(0);
        core::hint::black_box(&self.0);
    }
}

/// What Finish needs and the flash hasn't: the request's leaf hash and path, and a block's reveal (§7.3).
struct Context {
    e: u32,
    leaf: Node,
    path: [Node; H],
    reveal: Option<Reveal>,
}

/// The last released signature: the same message again is answered from it, at no leaf (§7.3).
struct Cache {
    e: u32,
    m: Message,
    c: u32,
    signature: [u8; SIG_LEN],
    reveal: Option<Reveal>,
}

/// Nonces the board keeps; the oldest is dropped first.
const NONCES: usize = 32;
const TOKEN: u64 = 1 << 32;

pub struct Signer<P: Platform> {
    parts: Parts<P>,
    keys: [KeyRam; K_MAX],
    nonces: [[u8; 32]; NONCES],
    nonce_len: usize,
    /// §5.1, the time rule: when the last order whose nonce was consumed was signed. It lives and goes with the nonces.
    last_order: u64,
    /// The tick, read once per request.
    now: u64,
    /// One PoP job for the whole board; RAM only.
    job: Option<pop::Job>,
}

impl<P: Platform> Signer<P> {
    /// After every start. No time passes while the board is off: each key's level is its record's bucket at `now`.
    pub fn new(parts: Parts<P>) -> Self {
        let now = parts.tick.now_ms();
        // Filled where it stays: the key RAM is about 6 KB a key, too much to build aside and move.
        let mut s = Self { parts, keys: [KeyRam::EMPTY; K_MAX], nonces: [[0; 32]; NONCES], nonce_len: 0, last_order: 0, now, job: None };
        for (k, ram) in s.keys.iter_mut().enumerate() {
            let record = s.parts.store.key(k as KeyId);
            (ram.level, ram.at, ram.goal) = (record.map_or(0, |r| r.bucket), now, record.map_or(0, |r| r.anomalies));
        }
        s
    }

    pub fn parts(&self) -> &Parts<P> {
        &self.parts
    }

    /// §5.1: the signing time of the last order whose nonce was consumed since the start; 0 = none.
    pub fn last_order(&self) -> u64 {
        self.last_order
    }

    /// The board time to the store's pacing, outside a request (INFO); `handle` does the same for every request.
    pub fn clock(&mut self) {
        self.parts.store.clock(self.parts.tick.now_ms());
    }

    pub fn idle(&mut self) {
        self.parts.store.idle(self.parts.tick.now_ms());
    }

    pub fn into_parts(self) -> Parts<P> {
        self.parts
    }

    /// KEY_STATUS, KEYS, BEGIN, FINISH, NONCE, ADMIN, POP; any other command: `BadRequest`.
    pub fn handle(&mut self, cmd: u8, payload: &[u8], reply: &mut [u8; wire::MAX_REPLY]) -> Result<usize, Refusal> {
        self.now = self.parts.tick.now_ms();
        self.parts.store.clock(self.now);
        match cmd {
            wire::KEY_STATUS => status::key_status(self, payload, reply),
            wire::KEYS => status::keys(self, payload, reply),
            wire::BEGIN => begin::begin(self, payload, reply),
            wire::FINISH => finish::finish(self, payload, reply),
            wire::NONCE => status::nonce(self, payload, reply),
            wire::ADMIN => admin::admin(self, payload),
            wire::POP => pop::pop(self, payload, reply),
            _ => Err(Refusal::BadRequest),
        }
    }

    fn slot(&self, key: KeyId) -> Result<usize, Refusal> {
        (usize::from(key) < K_MAX).then_some(usize::from(key)).ok_or(Refusal::UnknownKey)
    }
}

/// The bucket at `now`, in units of 2^-32 token: `min(D << 32, level + floor((now - at) RHO 2^32 / E_min))` in
/// u128. A clock below `at` is no time; a schedule without lengths would give no refill, not a division by zero.
fn level(now: u64, ram: &KeyRam, e_min: u64) -> u64 {
    let elapsed = u128::from(now.saturating_sub(ram.at));
    let refill = elapsed * u128::from(RHO) * u128::from(TOKEN) / u128::from(e_min.max(1));
    let top = u128::from(D) * u128::from(TOKEN);
    (u128::from(ram.level) + refill).min(top) as u64
}

/// The bucket.
impl<P: Platform> Signer<P> {
    fn board(&self) -> Result<&BoardRecord, Refusal> {
        self.parts.store.board().ok_or(Refusal::BoardFrozen)
    }

    /// §5.1: the hash of all the entries the board has, which an `AddFork` names in its `before` and `KEYS` prints:
    /// so no board holds a fork without every earlier one.
    fn schedule_hash(&self, schedule: &Schedule) -> [u8; 32] {
        self.parts.duties.schedule_hash(schedule, wire::Keys::present(schedule).unwrap_or(0))
    }

    /// `level(now)` under the schedule the board has now.
    fn level_now(&self, ram: &KeyRam) -> Result<u64, Refusal> {
        let e_min = self.parts.duties.e_min_ms(&self.board()?.schedule);
        Ok(level(self.now, ram, e_min))
    }

    fn whole(&self, ram: &KeyRam) -> Result<bool, Refusal> {
        Ok(self.level_now(ram)? >= TOKEN)
    }

    /// A whole token, or `NoToken`, which `cap_refusals` counts.
    fn need_token(&mut self, slot: usize) -> Result<(), Refusal> {
        if self.whole(&self.keys[slot])? {
            return Ok(());
        }
        Err(self.no_token(slot))
    }

    fn no_token(&mut self, slot: usize) -> Refusal {
        let ram = &mut self.keys[slot];
        ram.cap_refusals = ram.cap_refusals.saturating_add(1);
        Refusal::NoToken
    }

    /// Every key commit writes `bucket = level(now) - charge`; `level` and `at` move only once it succeeded,
    /// so after an error the RAM is what it was. An admin act's `Value` is `ActRefused`.
    fn commit_key(&mut self, slot: usize, next: &mut KeyRecord, charge: u32, admin: bool) -> Result<KeyRecord, Refusal> {
        next.bucket = self.level_now(&self.keys[slot])?.saturating_sub(u64::from(charge) << 32);
        let back = self.parts.store.commit_key(slot as KeyId, next).map_err(|e| errors::of(e, admin))?;
        let ram = &mut self.keys[slot];
        (ram.level, ram.at, ram.goal) = (back.bucket, ram.at.max(self.now), back.anomalies);
        // A frozen key's context is dropped.
        if matches!(back.phase, Phase::FrozenAnomaly | Phase::FrozenDamage) {
            ram.context = None;
        }
        Ok(back)
    }

    /// A new key's slot starts over with a full bucket.
    fn fresh(&mut self, slot: usize) {
        self.keys[slot] = KeyRam { level: u64::from(D) << 32, at: self.now, ..KeyRam::EMPTY };
    }

    /// Drops the kept nonce at `at`, which is below `nonce_len`; the later ones move up.
    fn drop_nonce(&mut self, at: usize) {
        self.nonces.copy_within(at + 1..self.nonce_len, at);
        self.nonce_len -= 1;
    }
}

/// Gives one unsealed secret to `f`; `VaultFailed` when the vault doesn't unseal it.
fn unseal<P: Platform>(s: &Signer<P>, item: &KeyItem, which: Secret, f: &mut dyn FnMut(&[u8; 32])) -> Result<(), Refusal> {
    if s.parts.vault.open(item, which, f) { Ok(()) } else { Err(Refusal::VaultFailed) }
}

/// A reply of whole parts; `None` from the writer means the board could not do its own work.
fn write_reply(reply: &mut [u8; wire::MAX_REPLY], parts: &[&[u8]]) -> Result<usize, Refusal> {
    let mut w = wire::Writer::new(reply);
    parts.iter().try_for_each(|p| w.put(p)).ok_or(Refusal::CommitFailed)?;
    Ok(w.len)
}

/// A finished signature on the wire: `SIGNED`, the signature, and the reveal if the duty was a block.
fn signed(reply: &mut [u8; wire::MAX_REPLY], signature: &[u8; SIG_LEN], reveal: Option<&Reveal>) -> Result<usize, Refusal> {
    match reveal {
        Some(reveal) => write_reply(reply, &[&[wire::SIGNED], signature, reveal.0.as_flattened()]),
        None => write_reply(reply, &[&[wire::SIGNED], signature]),
    }
}
