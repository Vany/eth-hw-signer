//! A store in RAM. It keeps the `max` rule of the monotone fields, can cut the n-th commit from now (nothing
//! written, or written and the answer lost to a power cut), and survives `into_parts` + `new`.
//!
//! The records are the store's own (the trait lends references to them): a test sets them up before `Signer::new`
//! and reads back what each commit publishes. What may change while the signer owns the store (the board state, a
//! cut) lives in a shared `Inner`.
use super::*;
use solo_api::records::*;
use solo_api::seams::*;
use solo_api::*;
use std::cell::RefCell;

/// How a cut behaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    Unwritten,
    Written,
}

/// Everything the store keeps, as values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Records {
    /// `None` on a new board; a wipe leaves the old one readable, as the real store may.
    pub identity: Option<Identity>,
    pub board: Option<BoardRecord>,
    pub keys: Vec<Option<KeyRecord>>,
    pub items: Vec<Option<KeyItem>>,
    pub next_admin: Option<[u8; 32]>,
}

struct Inner {
    state: BoardState,
    /// What the last commit published; before `Store::new`, what the test set up.
    records: Records,
    /// Commits made.
    seq: u64,
    /// Commit attempts so far; a cut names the n-th from now.
    attempts: u64,
    cut: Option<(u64, CommitError, Cut)>,
    /// The key commit that answers with another entry than the one written.
    mangle: Option<u64>,
    /// `Cuts` and the wait still left, ms, as `pacing` reports them.
    pacing: (u32, u64),
    /// What `starved` reports.
    starved: bool,
}

impl Inner {
    fn new(state: BoardState, records: Records) -> Self {
        Self { state, records, seq: 0, attempts: 0, cut: None, mangle: None, pacing: (0, 0), starved: false }
    }

    fn ready(&self) -> Result<(), CommitError> {
        (self.state == BoardState::Ready).then_some(()).ok_or(CommitError::State(self.state))
    }

    /// The n-th attempt from now fails as told, once.
    fn attempt(&mut self) -> Option<(CommitError, Cut)> {
        self.attempts += 1;
        let cut = self.cut.filter(|(at, _, _)| *at == self.attempts)?;
        self.cut = None;
        Some((cut.1, cut.2))
    }
}

/// The store's state as a test sees it: what was set up, then what the last commit published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Picture {
    pub state: BoardState,
    pub records: Records,
}

/// What a test holds, around the signer that owns the store.
#[derive(Clone)]
pub struct StoreHandle(Rc<RefCell<Inner>>);

impl StoreHandle {
    /// A board with no board record and no keys; a test sets those up before `Signer::new`.
    pub fn new(state: BoardState) -> Self {
        let records = Records {
            identity: (state != BoardState::AwaitProvisioning).then_some(Identity { board_id: [0xB0; 32], admin_hash: [0xAD; 32], rdp_level: 2, generation: 3, a_hw: 0 }),
            board: None,
            keys: vec![None; K_MAX],
            items: vec![None; K_MAX],
            next_admin: None,
        };
        Self(Rc::new(RefCell::new(Inner::new(state, records))))
    }

    pub fn picture(&self) -> Picture {
        let inner = self.0.borrow();
        Picture { state: inner.state, records: inner.records.clone() }
    }

    pub fn seq(&self) -> u64 {
        self.0.borrow().seq
    }

    pub fn record(&self, key: KeyId) -> Option<KeyRecord> {
        self.0.borrow().records.keys[usize::from(key)]
    }

    pub fn identity(&self) -> Option<Identity> {
        self.0.borrow().records.identity
    }

    pub fn board(&self) -> Option<BoardRecord> {
        self.0.borrow().records.board
    }

    pub fn next_admin(&self) -> Option<[u8; 32]> {
        self.0.borrow().records.next_admin
    }

    pub fn set_state(&self, state: BoardState) {
        self.0.borrow_mut().state = state;
    }

    /// Cuts the n-th commit from now, once.
    pub fn cut(&self, nth: u64, error: CommitError, cut: Cut) {
        let mut inner = self.0.borrow_mut();
        inner.cut = Some((inner.attempts + nth, error, cut));
    }

    /// The n-th key commit from now answers with another entry than the one written.
    pub fn mangle(&self, nth: u64) {
        let mut inner = self.0.borrow_mut();
        inner.mangle = Some(inner.attempts + nth);
    }

    /// What `pacing` reports: `Cuts` and the wait still left, ms.
    pub fn set_pacing(&self, cuts: u32, wait_ms: u64) {
        self.0.borrow_mut().pacing = (cuts, wait_ms);
    }

    pub fn set_starved(&self, starved: bool) {
        self.0.borrow_mut().starved = starved;
    }

    pub fn set_board(&self, board: BoardRecord) {
        self.0.borrow_mut().records.board = Some(board);
    }

    pub fn put(&self, key: KeyId, item: KeyItem, record: KeyRecord) {
        let mut inner = self.0.borrow_mut();
        let slot = usize::from(key);
        (inner.records.items[slot], inner.records.keys[slot]) = (Some(item), Some(record));
    }

    pub fn edit_record(&self, key: KeyId, edit: impl FnOnce(&mut KeyRecord)) {
        edit(self.0.borrow_mut().records.keys[usize::from(key)].as_mut().expect("a key in the slot"));
    }

    pub fn edit_item(&self, key: KeyId, edit: impl FnOnce(&mut KeyItem)) {
        edit(self.0.borrow_mut().records.items[usize::from(key)].as_mut().expect("a key in the slot"));
    }

    /// Before the signer is built: the board has never held this key, so there is no tombstone either.
    pub fn remove_key(&self, key: KeyId) {
        let mut inner = self.0.borrow_mut();
        let slot = usize::from(key);
        (inner.records.items[slot], inner.records.keys[slot]) = (None, None);
        if let Some(board) = &mut inner.records.board {
            board.tombstones.iter_mut().filter(|t| t.is_some_and(|t| t.slot == Some(key))).for_each(|t| *t = None);
        }
    }

    pub fn remove_item(&self, key: KeyId) {
        self.0.borrow_mut().records.items[usize::from(key)] = None;
    }

    /// Before the signer is built: the record alone is gone; the item and the tombstone stay, as after a damaged read.
    pub fn remove_record(&self, key: KeyId) {
        self.0.borrow_mut().records.keys[usize::from(key)] = None;
    }
}

/// The store the platform brings: the records are its own, each commit publishes them to the handle.
pub struct Store {
    handle: StoreHandle,
    events: Events,
    records: Records,
}

impl Store {
    pub fn new(handle: StoreHandle, events: Events) -> Self {
        let records = handle.0.borrow().records.clone();
        Self { handle, events, records }
    }

    fn ready(&self) -> Result<(), CommitError> {
        self.handle.0.borrow().ready()
    }

    fn attempt(&self) -> Option<(CommitError, Cut)> {
        self.handle.0.borrow_mut().attempt()
    }

    /// An unwritten cut answers before anything is written.
    fn unwritten(&self, fault: Option<(CommitError, Cut)>) -> Result<(), CommitError> {
        match fault {
            Some((error, Cut::Unwritten)) => Err(error),
            _ => Ok(()),
        }
    }

    /// Written: published, logged `commit n`, and answered as the cut says.
    fn done<T>(&mut self, value: T, fault: Option<(CommitError, Cut)>) -> Result<T, CommitError> {
        let mut inner = self.handle.0.borrow_mut();
        inner.records = self.records.clone();
        inner.seq += 1;
        self.events.log(format!("commit {}", inner.seq));
        match fault {
            Some((error, _)) => Err(error),
            None => Ok(value),
        }
    }
}

/// The monotone fields never fall, whatever the caller passes.
fn kept(next: &mut KeyRecord, stored: KeyRecord) {
    raise_marks(&mut next.marks, stored.marks);
    (next.next_leaf, next.anomalies, next.anomaly_base) = (
        next.next_leaf.max(stored.next_leaf),
        next.anomalies.max(stored.anomalies),
        next.anomaly_base.max(stored.anomaly_base),
    );
}

/// The marks of `to`, each raised to `from`'s.
fn raise_marks(to: &mut Marks, from: Marks) {
    to.block_slot_next = to.block_slot_next.max(from.block_slot_next);
    to.att_target_next = to.att_target_next.max(from.att_target_next);
    to.att_source_min = to.att_source_min.max(from.att_source_min);
    to.prefs_slot_next = to.prefs_slot_next.max(from.prefs_slot_next);
    to.ptc_slot_next = to.ptc_slot_next.max(from.ptc_slot_next);
}

/// §7.1: the time never falls, and the address changes only when it rises.
fn fee_ok(record: KeyRecord, stored: KeyRecord) -> bool {
    record.fee_at >= stored.fee_at && (record.fee == stored.fee || record.fee_at > stored.fee_at)
}

/// `Active` with `F` or more anomalies past the base, as the real store refuses it.
fn thawed(record: KeyRecord) -> bool {
    record.phase == Phase::Active && record.anomalies.saturating_sub(record.anomaly_base) >= F
}

impl solo_api::seams::Store for Store {
    fn state(&self) -> BoardState {
        self.handle.0.borrow().state
    }

    fn identity(&self) -> Option<&Identity> {
        self.records.identity.as_ref()
    }

    fn identity_blob(&self, out: &mut [u8; IDENTITY_BLOB_MAX]) -> Option<usize> {
        out[..3].copy_from_slice(b"kp\0");
        Some(3)
    }

    fn board(&self) -> Option<&BoardRecord> {
        self.records.board.as_ref()
    }

    fn item(&self, key: KeyId) -> Option<&KeyItem> {
        self.records.items[usize::from(key)].as_ref()
    }

    fn key(&self, key: KeyId) -> Option<&KeyRecord> {
        self.records.keys[usize::from(key)].as_ref()
    }

    fn commit_key(&mut self, key: KeyId, record: &KeyRecord) -> Result<KeyRecord, CommitError> {
        self.ready()?;
        let slot = usize::from(key);
        if slot >= K_MAX || self.records.items[slot].is_none() {
            return Err(CommitError::Value);
        }
        let Some(stored) = self.records.keys[slot] else { return Err(CommitError::Value) };
        // It neither enters nor leaves `Cold`, and doesn't retire or damage a key.
        let phase_ok = !matches!(record.phase, Phase::Retired | Phase::FrozenDamage) && (stored.phase == Phase::Cold) == (record.phase == Phase::Cold);
        if !phase_ok || !fee_ok(*record, stored) || !solo_api::records::entry_ok(&stored, record) || thawed(*record) {
            return Err(CommitError::Value);
        }
        let mut next = *record;
        kept(&mut next, stored);
        // The merge can lift a freeze the caller's copy did not show.
        if thawed(next) {
            return Err(CommitError::Value);
        }
        let fault = self.attempt();
        self.unwritten(fault)?;
        self.records.keys[slot] = Some(next);
        let other = InFlight { e: 1, m: [0x5a; 40], r0: None, stage: Stage::Used };
        let mangled = {
            let mut inner = self.handle.0.borrow_mut();
            let attempts = inner.attempts;
            inner.mangle.take_if(|at| *at == attempts).is_some()
        };
        self.done((), fault)?;
        Ok(if mangled { KeyRecord { in_flight: Some(other), ..next } } else { next })
    }

    /// As `seams.rs` says: `Value` for a public key that has a tombstone, in a slot or not, and when the table is full.
    fn commit_new_key(&mut self, key: KeyId, item: &KeyItem, record: &KeyRecord, ceiling: u64) -> Result<(), CommitError> {
        self.ready()?;
        let slot = usize::from(key);
        let hash = pubkey_hash(&item.pubkey);
        let room = self.records.board.is_none_or(|b| b.tombstones.iter().any(Option::is_none) && !b.tombstones.iter().flatten().any(|t| t.pubkey_hash == hash));
        if !room || matches!(record.phase, Phase::Retired | Phase::FrozenDamage) || thawed(*record) {
            return Err(CommitError::Value);
        }
        if slot >= K_MAX || self.records.keys[slot].is_some() || self.records.items[slot].is_some() {
            return Err(CommitError::Value);
        }
        let fault = self.attempt();
        self.unwritten(fault)?;
        (self.records.items[slot], self.records.keys[slot]) = (Some(*item), Some(*record));
        if let Some(board) = &mut self.records.board {
            board.ceilings[slot] = ceiling;
            let free = board.tombstones.iter_mut().find(|t| t.is_none()).expect("room for a tombstone");
            let floors = (record.next_leaf, record.marks);
            *free = Some(Tombstone { pubkey_hash: hash, s_in: self.handle.seq() + 1, slot: Some(key), next_leaf: floors.0, marks: floors.1 });
        }
        self.done((), fault)
    }

    /// As `seams.rs` says: the stored phase `Cold` and the new one `Active`, else `Value`; the tombstone gets this
    /// commit's `seq` as its `s_in` and the record's marks; `next_leaf` is the item's `lo`, or the tombstone's own
    /// floor when this board signed in the range before (`Value` at `hi`: every leaf is used); the marks are the
    /// maximum of the new record's, the stored ones and the tombstone's.
    fn commit_start(&mut self, key: KeyId, record: &KeyRecord, ceiling: u64) -> Result<KeyRecord, CommitError> {
        self.ready()?;
        let slot = usize::from(key);
        let tomb_of = |board: &Option<BoardRecord>| board.as_ref().and_then(|b| b.tombstones.iter().flatten().find(|t| t.slot == Some(key))).copied();
        let Some(mut tomb) = tomb_of(&self.records.board) else { return Err(CommitError::Value) };
        let (Some(item), Some(stored)) = (self.records.items.get(slot).copied().flatten(), self.records.keys.get(slot).copied().flatten()) else { return Err(CommitError::Value) };
        if stored.phase != Phase::Cold || record.phase != Phase::Active || !fee_ok(*record, stored) {
            return Err(CommitError::Value);
        }
        let (lo, hi) = (item.range.lo, item.range.hi);
        let own = tomb.next_leaf;
        let next_leaf = if lo < own && u64::from(own) <= hi {
            if u64::from(own) == hi {
                return Err(CommitError::Value);
            }
            own
        } else {
            lo
        };
        let fault = self.attempt();
        self.unwritten(fault)?;
        let mut next = *record;
        next.next_leaf = next_leaf;
        raise_marks(&mut next.marks, stored.marks);
        raise_marks(&mut next.marks, tomb.marks);
        next.anomalies = next.anomalies.max(stored.anomalies);
        next.anomaly_base = next.anomaly_base.max(stored.anomaly_base);
        if thawed(next) {
            next.phase = Phase::FrozenAnomaly;
        }
        (tomb.s_in, tomb.next_leaf, tomb.marks) = (self.handle.0.borrow().seq + 1, tomb.next_leaf.max(next_leaf), next.marks);
        if let Some(board) = self.records.board.as_mut() {
            if let Some(t) = board.tombstones.iter_mut().find_map(|t| t.as_mut().filter(|t| t.slot == Some(key))) {
                *t = tomb;
            }
            board.ceilings[slot] = ceiling;
        }
        self.records.keys[slot] = Some(next);
        self.done(next, fault)
    }

    /// As `seams.rs` says: `Value` for a hash that has no tombstone or whose tombstone names no slot; else the slot
    /// is emptied and its ceiling 0, and the tombstone stays without its slot, its floors raised to the record's.
    fn release(&mut self, pubkey_hash: &[u8; 32]) -> Result<(), CommitError> {
        self.ready()?;
        let held = |t: &Tombstone| t.pubkey_hash == *pubkey_hash && t.slot.is_some();
        let slot = self.records.board.as_ref().and_then(|b| b.tombstones.iter().flatten().find(|t| held(t))).and_then(|t| t.slot).map(usize::from);
        let Some(slot) = slot else { return Err(CommitError::Value) };
        let floors = self.records.keys.get(slot).copied().flatten().map(|r| (r.next_leaf, r.marks));
        let fault = self.attempt();
        self.unwritten(fault)?;
        if let Some(board) = self.records.board.as_mut() {
            if let Some(tomb) = board.tombstones.iter_mut().find_map(|t| t.as_mut().filter(|t| held(t))) {
                if let Some((next_leaf, marks)) = floors {
                    tomb.next_leaf = tomb.next_leaf.max(next_leaf);
                    raise_marks(&mut tomb.marks, marks);
                }
                tomb.slot = None;
            }
            board.ceilings[slot] = 0;
        }
        (self.records.keys[slot], self.records.items[slot]) = (None, None);
        self.done((), fault)
    }

    fn commit_board(&mut self, record: &BoardRecord) -> Result<(), CommitError> {
        self.ready()?;
        if self.records.board.is_some_and(|b| b.ceilings.iter().zip(&record.ceilings).any(|(old, new)| new < old)) {
            return Err(CommitError::Value);
        }
        let fault = self.attempt();
        self.unwritten(fault)?;
        let tombstones = self.records.board.map_or([None; K_TOMB], |b| b.tombstones);
        self.records.board = Some(BoardRecord { tombstones, ..*record });
        self.done((), fault)
    }

    fn provision(&mut self, identity: &Identity, blob: &[u8], board: &BoardRecord) -> Result<(), CommitError> {
        let state = self.handle.0.borrow().state;
        if state != BoardState::AwaitProvisioning {
            return Err(CommitError::State(state));
        }
        if blob.len() > IDENTITY_BLOB_MAX {
            return Err(CommitError::Value);
        }
        let fault = self.attempt();
        self.unwritten(fault)?;
        // The level, the generation and the high-water mark are the store's.
        self.records.identity = Some(Identity { rdp_level: 2, generation: 1, a_hw: 0, ..*identity });
        self.records.board = Some(BoardRecord { tombstones: [None; K_TOMB], ..*board });
        self.records.next_admin = None;
        self.handle.0.borrow_mut().state = BoardState::Ready;
        self.done((), fault)
    }

    fn wipe(&mut self, next_admin: &[u8; 32]) -> Result<(), CommitError> {
        let state = self.handle.0.borrow().state;
        if !matches!(state, BoardState::Ready | BoardState::Frozen(_)) {
            return Err(CommitError::State(state));
        }
        let fault = self.attempt();
        self.unwritten(fault)?;
        self.records = Records {
            identity: self.records.identity,
            board: None,
            keys: vec![None; K_MAX],
            items: vec![None; K_MAX],
            next_admin: Some(*next_admin),
        };
        self.handle.0.borrow_mut().state = BoardState::AwaitProvisioning;
        self.done((), fault)
    }

    fn next_admin(&self) -> Option<[u8; 32]> {
        self.records.next_admin
    }

    fn clock(&mut self, now_ms: u64) {
        self.events.log(format!("clock {now_ms}"));
    }

    fn idle(&mut self, now_ms: u64) {
        self.clock(now_ms);
        self.events.log(format!("idle {now_ms}"));
    }

    fn pacing(&self) -> (u32, u64) {
        self.handle.0.borrow().pacing
    }

    fn starved(&self) -> bool {
        self.handle.0.borrow().starved
    }
}
