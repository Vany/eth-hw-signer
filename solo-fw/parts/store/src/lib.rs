#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
//! The board's durable state (§6.2, §6.5, §6.6): an append-only log of records in flash, each set of records closed by a
//! manifest that names the current heads; four registers and the rollback counter outside the flash place the log. A
//! power cut at any instant, an old copy of the flash, a lost counter: none brings back an older state as current.
//! When in doubt the board freezes; it never guesses.
mod boot;
mod codec;
mod commit;
mod crc;
mod erase;
mod format;
mod provision;
mod wipe;
mod write;

use crate::codec::IDENTITY_FIXED;
use crate::crc::Crc;
use crate::format::{be32, be64, words_of, Header, Man, KIND_IDENTITY};
use hal::Flash;
use solo_api::records::*;
use solo_api::seams::*;
use solo_api::*;

pub(crate) const PAGE_WORDS: usize = 512;
pub(crate) const SEG_PAGES: usize = 16;
pub(crate) const SEG_WORDS: usize = PAGE_WORDS * SEG_PAGES;
pub(crate) const SEGMENTS: usize = 4;
pub(crate) const WORDS: usize = SEG_WORDS * SEGMENTS;
pub(crate) const PAGE_BYTES: usize = PAGE_WORDS * 16;
pub(crate) const PAGE_COUNT: usize = SEGMENTS * SEG_PAGES;
/// Erases that wait start this late after the board's start, ms.
pub(crate) const WAIT_MS: u64 = 600_000;
pub(crate) const SEQ_MAX: u64 = 1 << 40;
/// 20 keys, 20 items, board, identity.
pub(crate) const MAX_HEADS: usize = 42;
pub(crate) const NO_SEG: u8 = 0xFF;
pub(crate) const NO_ADDR: u16 = 0xFFFF;
pub(crate) const BUFFER_BYTES: usize = 13 * 1024;
/// The `Segments` register, four bits per segment.
pub(crate) const SEG_UNKNOWN: u8 = 0;
pub(crate) const SEG_ERASED: u8 = 1;
pub(crate) const SEG_USED: u8 = 2;
pub(crate) const SEG_ERASING: u8 = 3;

pub(crate) type Res<T> = Result<T, CommitError>;

/// What a slot holds in RAM.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slot {
    Empty,
    Ok,
    Damaged,
}

/// The wiped record as a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Wiped {
    pub next_admin: [u8; 32],
    pub tombstones: [Option<Tombstone>; K_TOMB],
    pub generation: u32,
    pub a_hw: u32,
}

pub struct SoloStore<F: Flash, A: Anchor, R: Retained> {
    flash: F,
    anchor: A,
    regs: R,
    rdp_level: u8,
    state: BoardState,
    /// The newest manifest, R.
    man: Option<Man>,
    keys: [KeyRecord; K_MAX],
    key_slot: [Slot; K_MAX],
    items: [KeyItem; K_MAX],
    item_slot: [Slot; K_MAX],
    board: BoardRecord,
    board_slot: Slot,
    identity: Option<Identity>,
    /// The identity record's word address, for its blob; meaningful while `identity` is `Some`.
    identity_at: usize,
    next_admin: Option<[u8; 32]>,
    /// A bit per segment whose erase failed or didn't read blank since the start.
    stuck: u8,
    /// A bit per segment whose waiting erase `idle` tried since the start.
    erase_tried: u8,
    /// `clock` has shown enough uptime for this boot's cut wait, or `Cuts` was 0 at `open`.
    paced: bool,
    /// The highest `now_ms` a `clock` call gave this boot; 0 before the first.
    seen_ms: u64,
    /// `starved`'s answer.
    starved: bool,
    /// One work buffer: one record at a time.
    buf: [u8; BUFFER_BYTES],
}

pub(crate) const fn zero_item() -> KeyItem {
    KeyItem {
        pubkey: PublicKey { p: [0; N], root: [0; N] },
        b: 0,
        range: LeafRange { lo: 0, hi: 0 },
        vrf_root: [0; 40],
        network: Network { genesis_validators_root: [0; 32], chain_id: 0, genesis_time: 0 },
        sealed_seed: [0; 64],
        sealed_prf: [0; 64],
        sealed_vrf: [0; 64],
    }
}

const fn zero_board() -> BoardRecord {
    BoardRecord { tombstones: [None; K_TOMB], schedule: Schedule { entries: [None; MAX_FORKS] }, ceilings: [0; K_MAX] }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// Runs the boot procedure. Any other flash geometry: every call answers as `Factory`.
    pub fn open(flash: F, anchor: A, registers: R, rdp_level: u8) -> Self {
        let g = flash.geometry();
        let mut s = Self {
            flash,
            anchor,
            regs: registers,
            rdp_level,
            state: BoardState::Ready,
            man: None,
            keys: [KeyRecord::new(0); K_MAX],
            key_slot: [Slot::Empty; K_MAX],
            items: [zero_item(); K_MAX],
            item_slot: [Slot::Empty; K_MAX],
            board: zero_board(),
            board_slot: Slot::Empty,
            identity: None,
            identity_at: WORDS,
            next_admin: None,
            stuck: 0,
            erase_tried: 0,
            paced: true,
            seen_ms: 0,
            starved: false,
            buf: [0; BUFFER_BYTES],
        };
        if (g.word_bytes, g.page_bytes, g.page_count) == (16, PAGE_BYTES, PAGE_COUNT) {
            s.boot();
            // A boot with a cut count > 0 waits until `clock` shows the wait, even on a clean boot.
            if s.cut_count() != 0 {
                s.paced = false;
            }
        } else {
            s.state = BoardState::Factory;
        }
        s
    }

    pub fn into_parts(self) -> (F, A, R) {
        (self.flash, self.anchor, self.regs)
    }

    /// Freezes the board with `cause` unless an earlier state stands (the first cause of the freeze stays); gives the refusal.
    pub(crate) fn freeze(&mut self, cause: Freeze) -> CommitError {
        if !matches!(self.state, BoardState::Frozen(_) | BoardState::Factory) {
            self.state = BoardState::Frozen(cause);
        }
        CommitError::State(self.state)
    }

    /// `CounterFault` whatever the state: a wipe's wrong bump names it (the wipe's step 4).
    pub(crate) fn fault(&mut self) -> CommitError {
        self.state = BoardState::Frozen(Freeze::CounterFault);
        CommitError::State(self.state)
    }

    /// After every `set` read it back; different: the board freezes with `CounterFault`.
    pub(crate) fn set_reg(&mut self, reg: Register, value: u32) -> Res<()> {
        self.regs.set(reg, value);
        if self.regs.get(reg) == value {
            Ok(())
        } else {
            Err(self.freeze(Freeze::CounterFault))
        }
    }

    pub(crate) fn seg_state(&self, seg: usize) -> u8 {
        (self.regs.get(Register::Segments) >> (4 * seg)) as u8 & 0xF
    }

    pub(crate) fn set_seg(&mut self, seg: usize, state: u8) -> Res<()> {
        let shift = 4 * seg;
        let v = (self.regs.get(Register::Segments) & !(0xFu32 << shift)) | ((state as u32) << shift);
        self.set_reg(Register::Segments, v)
    }

    /// `Next`: the segment and the first word no program was ever started on; what doesn't decode is a full segment 0.
    pub(crate) fn next_pos(&self) -> (usize, usize) {
        let v = self.regs.get(Register::Next);
        let (seg, off) = ((v >> 16) as usize, (v & 0xFFFF) as usize);
        if seg < SEGMENTS && off <= SEG_WORDS {
            (seg, off)
        } else {
            (0, SEG_WORDS)
        }
    }

    pub(crate) fn live(&self) -> u32 {
        self.anchor.read()
    }

    /// The cut count: lower 16 bits of `Cuts`. The upper 16 hold the last counted `Next`.
    pub(crate) fn cut_count(&self) -> u32 {
        self.regs.get(Register::Cuts) & 0xFFFF
    }

    /// `Next` as stored in `Cuts`: segment in 2 bits, offset in 14.
    pub(crate) fn next_mark(&self) -> u32 {
        let (seg, off) = self.next_pos();
        ((seg as u32) << 14) | (off as u32)
    }

    /// Seconds to wait after `cuts` cut boots: `min(2^cuts, 600)`; 0 is no wait.
    /// While a wait is on, a count of 0 is not believed: the longest wait applies.
    fn wait_now(cuts: u32) -> u64 {
        if cuts == 0 {
            WAIT_MS
        } else {
            Self::cut_wait_ms(cuts)
        }
    }

    pub(crate) fn cut_wait_ms(cuts: u32) -> u64 {
        if cuts == 0 {
            0
        } else {
            let secs = if cuts >= 32 { 600 } else { (1u32 << cuts).min(600) };
            u64::from(secs) * 1000
        }
    }

    /// `RetryLater` until `clock` has shown the wait; nothing is touched.
    pub(crate) fn pace(&self) -> Res<()> {
        if self.paced {
            Ok(())
        } else {
            Err(CommitError::RetryLater)
        }
    }

    /// `Cuts` and the wait still left, ms: for `INFO`.
    pub fn pacing(&self) -> (u32, u64) {
        let cuts = self.cut_count();
        if self.paced {
            (cuts, 0)
        } else {
            (cuts, Self::wait_now(cuts).saturating_sub(self.seen_ms))
        }
    }

    /// Time for pacing and the 600 s clear of the cut count; no erase, no flash.
    pub(crate) fn clock_now(&mut self, now_ms: u64) {
        // A later smaller `now_ms` never shortens the wait already earned.
        self.seen_ms = self.seen_ms.max(now_ms);
        let cuts = self.cut_count();
        // Registers lost while the board runs (the count and `Last` both read 0): end the wait, so the next commit
        // reaches the boot check and freezes (`CounterLost`) instead of answering `RetryLater`. A count reading 0
        // alone, with `Last` intact, does not end a wait.
        let lost = cuts == 0 && self.regs.get(Register::Last) == 0;
        if lost || self.seen_ms >= Self::wait_now(cuts) {
            self.paced = true;
        }
        // The count := 0 from `clock` once this boot has run 600 s; the position stays. Not on Frozen or Factory.
        if self.seen_ms >= WAIT_MS && cuts != 0 && matches!(self.state, BoardState::Ready | BoardState::AwaitProvisioning) {
            let kept = self.regs.get(Register::Cuts) & 0xFFFF_0000;
            let _ = self.set_reg(Register::Cuts, kept);
            self.paced = true;
        }
    }

    /// One bump, which must read as the value before + 1 and as the `A_rec` just written; gives what it reads.
    pub(crate) fn bump_checked(&mut self, want: u32) -> Res<u32> {
        let before = self.live();
        let got = self.anchor.bump();
        if before.checked_add(1) == Some(want) && got == want {
            Ok(got)
        } else {
            Err(self.freeze(Freeze::CounterFault))
        }
    }

    /// Bumps until the counter reads `target`, each checked: a stuck counter stops the board, not the loop.
    pub(crate) fn bump_until(&mut self, target: u32) -> Res<()> {
        while self.live() < target {
            let next = self.live().checked_add(1).ok_or_else(|| self.freeze(Freeze::CounterFault))?;
            self.bump_checked(next)?;
        }
        Ok(())
    }
}

impl<F: Flash, A: Anchor, R: Retained> SoloStore<F, A, R> {
    /// The identity's key material, read from the flash with the CRC checked again.
    fn read_identity_blob(&self, out: &mut [u8; IDENTITY_BLOB_MAX]) -> Option<usize> {
        self.identity.as_ref()?;
        let at = self.identity_at;
        let h = self.flash.read_word(at).ok()?;
        let head = Header::parse(h).filter(|h| h.kind == KIND_IDENTITY)?;
        if at + 2 + head.words > WORDS {
            return None;
        }
        let mut crc = Crc::new();
        crc.update(&h);
        let (mut len, mut high) = (None, 0);
        for i in 0..head.words {
            let w = self.flash.read_word(at + 1 + i).ok()?;
            crc.update(&w);
            let start = 16 * i;
            if start <= IDENTITY_FIXED - 2 && IDENTITY_FIXED <= start + 16 {
                len = Some(u16::from_be_bytes([w[IDENTITY_FIXED - 2 - start], w[IDENTITY_FIXED - 1 - start]]) as usize);
            }
            for j in IDENTITY_FIXED.max(start)..start + 16 {
                let byte = w[j - start];
                match out.get_mut(j - IDENTITY_FIXED) {
                    // Every byte the caller has room for is written, zeros too: nothing old stays.
                    Some(o) => *o = byte,
                    // Beyond it only the zero padding of the last word may lie.
                    None if byte != 0 => return None,
                    None => {}
                }
                if byte != 0 {
                    high = high.max(j - IDENTITY_FIXED + 1);
                }
            }
        }
        let fin = self.flash.read_word(at + 1 + head.words).ok()?;
        crc.update(&fin[..12]);
        if be64(&fin[..8]) != head.seq || be32(&fin[12..]) != crc.finish() {
            return None;
        }
        let len = len.filter(|l| head.words == words_of(IDENTITY_FIXED + l))?;
        (len >= high).then_some(len)
    }
}

impl<F: Flash, A: Anchor, R: Retained> Store for SoloStore<F, A, R> {
    fn state(&self) -> BoardState {
        self.state
    }

    fn identity(&self) -> Option<&Identity> {
        self.identity.as_ref()
    }

    fn identity_blob(&self, out: &mut [u8; IDENTITY_BLOB_MAX]) -> Option<usize> {
        self.read_identity_blob(out)
    }

    fn board(&self) -> Option<&BoardRecord> {
        (self.board_slot == Slot::Ok).then_some(&self.board)
    }

    /// `None` only for an empty slot, or a damaged item.
    fn item(&self, key: KeyId) -> Option<&KeyItem> {
        let slot = usize::from(key);
        (slot < K_MAX && self.item_slot[slot] == Slot::Ok).then_some(&self.items[slot])
    }

    /// `None` only for an empty slot; a damaged key shows `FrozenDamage`.
    fn key(&self, key: KeyId) -> Option<&KeyRecord> {
        let slot = usize::from(key);
        (slot < K_MAX && self.key_slot[slot] != Slot::Empty).then_some(&self.keys[slot])
    }

    fn commit_key(&mut self, key: KeyId, record: &KeyRecord) -> Result<KeyRecord, CommitError> {
        self.commit_key_impl(key, record)
    }

    fn commit_new_key(&mut self, key: KeyId, item: &KeyItem, record: &KeyRecord, ceiling: u64) -> Result<(), CommitError> {
        self.commit_new_key_impl(key, item, record, ceiling)
    }

    fn commit_start(&mut self, key: KeyId, record: &KeyRecord, ceiling: u64) -> Result<KeyRecord, CommitError> {
        self.commit_start_impl(key, record, ceiling)
    }

    fn release(&mut self, pubkey_hash: &[u8; 32]) -> Result<(), CommitError> {
        self.release_impl(pubkey_hash)
    }

    fn commit_board(&mut self, record: &BoardRecord) -> Result<(), CommitError> {
        self.commit_board_impl(record)
    }

    fn provision(&mut self, identity: &Identity, blob: &[u8], board: &BoardRecord) -> Result<(), CommitError> {
        self.provision_impl(identity, blob, board)
    }

    fn wipe(&mut self, next_admin: &[u8; 32]) -> Result<(), CommitError> {
        self.wipe_impl(next_admin)
    }

    fn next_admin(&self) -> Option<[u8; 32]> {
        self.next_admin
    }

    fn pacing(&self) -> (u32, u64) {
        SoloStore::pacing(self)
    }

    fn starved(&self) -> bool {
        self.starved
    }

    fn clock(&mut self, now_ms: u64) {
        self.clock_now(now_ms);
    }

    fn idle(&mut self, now_ms: u64) {
        self.clock_now(now_ms);
        self.idle_erases(now_ms);
    }
}
