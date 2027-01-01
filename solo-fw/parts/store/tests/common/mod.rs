//! The shared `World` of the store's tests: flash, registers and the counter in one struct, with one counter of steps (a
//! word program, a page erase, a register write, a bump). `cut_at(n, mode)`: step n is the last thing that happens, then
//! every call fails until `restart()`.
pub use hal::{Flash, FlashError, Geometry};
pub use solo_api::records::*;
pub use solo_api::seams::*;
pub use solo_api::*;
pub use std::cell::RefCell;
pub use std::rc::Rc;

pub mod fmt;
use solo_api::seams::{Anchor, Retained};

pub const WORDS: usize = 32_768;
pub const PAGE_WORDS: usize = 512;
pub const BLANK: [u8; 16] = [0xFF; 16];

/// How the cut step ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// A program: nothing landed; the word landed; garbage from a seed; the word reads as `EccNmi`; reads blank now and
    /// as garbage after the next restart.
    Nothing,
    Landed,
    Garbage(u64),
    EccNmi,
    BlankNow(u64),
    /// An erase: nothing; half the page garbage; half the page unreadable; all blank but the register not yet written.
    EraseNothing,
    EraseHalfGarbage(u64),
    EraseHalfUnreadable,
    EraseDone,
    /// A register write or a bump: before it, after it.
    Before,
    After,
}

impl Mode {
    /// The modes that apply to a step of this kind.
    pub fn of(kind: StepKind) -> &'static [Mode] {
        match kind {
            StepKind::Program => &[Mode::Nothing, Mode::Landed, Mode::Garbage(7), Mode::EccNmi, Mode::BlankNow(9)],
            StepKind::Erase => &[Mode::EraseNothing, Mode::EraseHalfGarbage(5), Mode::EraseHalfUnreadable, Mode::EraseDone],
            StepKind::Register | StepKind::Bump => &[Mode::Before, Mode::After],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKind {
    Program,
    Erase,
    Register,
    Bump,
}

/// A bump that doesn't raise the counter by one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BumpMode {
    Stuck,
    Jump,
    Fall,
}

/// Garbage, deterministic from a seed, never blank.
pub fn garbage(seed: u64) -> [u8; 16] {
    let mut w = [0u8; 16];
    let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
    for b in w.iter_mut() {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *b = (s >> 24) as u8 & 0x7F;
    }
    w
}

#[derive(Clone)]
pub struct World {
    pub words: Vec<[u8; 16]>,
    pub unreadable: Vec<bool>,
    /// Reads blank now and as garbage after the next restart.
    pub blank_now: Vec<bool>,
    pub regs: [u32; 4],
    pub counter: u32,
    pub steps: u64,
    pub cut: Option<(u64, Mode)>,
    pub dead: bool,
    /// Word addresses whose next reads fail, once each time.
    pub read_faults: Vec<(usize, u32)>,
    /// Word addresses whose read number `k` (counting from now) fails: once, or with `true` that one and all after it.
    pub numbered_faults: Vec<(usize, u32, bool)>,
    /// A page whose erase always fails.
    pub erase_fail: Vec<usize>,
    pub bump_mode: Option<BumpMode>,
    /// Honest bumps before `bump_mode` takes effect.
    pub bump_skip: u32,
    pub log: Vec<StepKind>,
    pub erases: u64,
    pub programs: u64,
    /// Every word that landed without a cut, in order.
    pub landed: Vec<(usize, [u8; 16])>,
    /// The last refused program: its address, why, the step count and the armed cut.
    pub last_err: Option<(usize, &'static str, u64, Option<(u64, Mode)>)>,
    /// Programs still to fail with power on, nothing written.
    pub program_faults: Option<u32>,
    /// When set, `get(Cuts)` returns this, so a write's read-back fails.
    pub cuts_lie: Option<u32>,
}

impl World {
    pub fn new() -> Self {
        Self {
            words: vec![BLANK; WORDS],
            unreadable: vec![false; WORDS],
            blank_now: vec![false; WORDS],
            regs: [0; 4],
            counter: 0,
            steps: 0,
            cut: None,
            dead: false,
            read_faults: Vec::new(),
            numbered_faults: Vec::new(),
            erase_fail: Vec::new(),
            bump_mode: None,
            bump_skip: 0,
            log: Vec::new(),
            erases: 0,
            programs: 0,
            landed: Vec::new(),
            last_err: None,
            program_faults: None,
            cuts_lie: None,
        }
    }

    pub fn cut_at(&mut self, n: u64, mode: Mode) {
        self.cut = Some((n, mode));
    }

    /// Power came back: the transient faults end; a word that read blank reads as what it holds.
    pub fn restart(&mut self) {
        self.dead = false;
        self.cut = None;
        self.blank_now.iter_mut().for_each(|b| *b = false);
        self.read_faults.clear();
        self.numbered_faults.clear();
    }

    pub fn lose_registers(&mut self) {
        self.regs = [0; 4];
    }

    /// Whether this step happens; the cut step is the last one. Gives the mode of a cut at this step.
    fn step(&mut self, kind: StepKind) -> Option<Option<Mode>> {
        if self.dead {
            return None;
        }
        self.steps += 1;
        let cut = self.cut.filter(|(n, _)| *n + 1 == self.steps).map(|(_, m)| m);
        if cut.is_some() {
            self.dead = true;
        } else {
            self.log.push(kind);
        }
        Some(cut)
    }

    pub fn read(&mut self, addr: usize) -> Result<[u8; 16], FlashError> {
        if self.dead || addr >= WORDS {
            return Err(FlashError::EccNmi);
        }
        if let Some(i) = self.read_faults.iter().position(|&(a, n)| a == addr && n > 0) {
            self.read_faults[i].1 -= 1;
            return Err(FlashError::EccNmi);
        }
        if let Some(i) = self.numbered_faults.iter().position(|&(a, _, _)| a == addr) {
            if self.numbered_faults[i].1 == 0 {
                if self.numbered_faults.remove(i).2 {
                    self.read_faults.push((addr, u32::MAX));
                }
                return Err(FlashError::EccNmi);
            }
            self.numbered_faults[i].1 -= 1;
        }
        if self.unreadable[addr] {
            return Err(FlashError::EccNmi);
        }
        Ok(if self.blank_now[addr] { BLANK } else { self.words[addr] })
    }

    /// The next `n` reads of `addr` fail.
    pub fn fail_reads(&mut self, addr: usize, n: u32) {
        self.read_faults.push((addr, n));
    }

    /// The `k`-th read of `addr` from now fails, once: `skip` reads go first.
    pub fn fail_read_numbered(&mut self, addr: usize, skip: u32) {
        self.numbered_faults.push((addr, skip, false));
    }

    /// Every read of `addr` fails after the next `skip` ones, until the restart.
    pub fn fail_reads_after(&mut self, addr: usize, skip: u32) {
        self.numbered_faults.push((addr, skip, true));
    }

    /// A word unreadable until its page is erased.
    pub fn damage(&mut self, addr: usize) {
        self.unreadable[addr] = true;
    }

    pub fn program(&mut self, addr: usize, word: [u8; 16]) -> Result<(), FlashError> {
        let Some(mode) = self.step(StepKind::Program) else {
            self.last_err = Some((addr, "dead", self.steps, self.cut));
            return Err(FlashError::PowerLoss);
        };
        if addr >= WORDS || self.words[addr] != BLANK || self.unreadable[addr] {
            self.last_err = Some((addr, "not erased", self.steps, self.cut));
            return Err(FlashError::NotErased);
        }
        if let Some(n) = self.program_faults {
            self.program_faults = (n > 1).then_some(n - 1);
            return Err(FlashError::WriteFault);
        }
        self.programs += 1;
        if mode.is_some() {
            self.last_err = Some((addr, "cut", self.steps, self.cut));
        }
        match mode {
            None => {
                self.words[addr] = word;
                self.landed.push((addr, word));
                Ok(())
            }
            Some(Mode::Landed) => {
                self.words[addr] = word;
                Err(FlashError::PowerLoss)
            }
            Some(Mode::Nothing) | Some(Mode::EraseNothing) | Some(Mode::Before) => Err(FlashError::PowerLoss),
            Some(Mode::Garbage(s)) | Some(Mode::BlankNow(s)) | Some(Mode::EraseHalfGarbage(s)) => {
                self.words[addr] = garbage(s.wrapping_add(addr as u64));
                if matches!(mode, Some(Mode::BlankNow(_))) {
                    self.blank_now[addr] = true;
                }
                Err(FlashError::PowerLoss)
            }
            Some(Mode::EccNmi) | Some(Mode::EraseHalfUnreadable) => {
                self.words[addr] = word;
                self.unreadable[addr] = true;
                Err(FlashError::PowerLoss)
            }
            Some(_) => {
                self.words[addr] = word;
                Err(FlashError::PowerLoss)
            }
        }
    }

    pub fn erase_page(&mut self, page: usize) -> Result<(), FlashError> {
        let Some(mode) = self.step(StepKind::Erase) else { return Err(FlashError::PowerLoss) };
        if page >= 64 {
            return Err(FlashError::NotErased);
        }
        if self.erase_fail.contains(&page) {
            return Err(FlashError::WriteFault);
        }
        let base = page * PAGE_WORDS;
        let blank = |w: &mut World, i: usize| {
            w.words[base + i] = BLANK;
            w.unreadable[base + i] = false;
            w.blank_now[base + i] = false;
        };
        match mode {
            None => (0..PAGE_WORDS).for_each(|i| blank(self, i)),
            Some(Mode::EraseDone) | Some(Mode::After) => {
                (0..PAGE_WORDS).for_each(|i| blank(self, i));
                return Ok(());
            }
            Some(Mode::EraseNothing) | Some(Mode::Before) => return Err(FlashError::PowerLoss),
            Some(Mode::EraseHalfGarbage(s)) => {
                (0..PAGE_WORDS / 2).for_each(|i| blank(self, i));
                (PAGE_WORDS / 2..PAGE_WORDS).for_each(|i| self.words[base + i] = garbage(s.wrapping_add(i as u64)));
            }
            Some(Mode::EraseHalfUnreadable) => {
                (0..PAGE_WORDS / 2).for_each(|i| blank(self, i));
                (PAGE_WORDS / 2..PAGE_WORDS).for_each(|i| self.unreadable[base + i] = true);
            }
            Some(_) => (0..PAGE_WORDS).for_each(|i| blank(self, i)),
        }
        self.erases += 1;
        Ok(())
    }

    pub fn get(&mut self, reg: Register) -> u32 {
        if self.dead {
            return u32::MAX;
        }
        if matches!(reg, Register::Cuts) {
            if let Some(v) = self.cuts_lie {
                return v;
            }
        }
        self.regs[reg as usize]
    }

    pub fn set(&mut self, reg: Register, value: u32) {
        let Some(mode) = self.step(StepKind::Register) else { return };
        match mode {
            Some(Mode::Before) | Some(Mode::EraseNothing) | Some(Mode::Nothing) => {}
            _ => self.regs[reg as usize] = value,
        }
    }

    pub fn anchor(&mut self) -> u32 {
        self.counter
    }

    pub fn bump(&mut self) -> u32 {
        let Some(mode) = self.step(StepKind::Bump) else { return self.counter };
        match mode {
            Some(Mode::Before) | Some(Mode::Nothing) | Some(Mode::EraseNothing) => return self.counter,
            _ => {}
        }
        if self.bump_skip > 0 {
            self.bump_skip -= 1;
            self.counter = self.counter.saturating_add(1);
            return self.counter;
        }
        self.counter = match self.bump_mode {
            Some(BumpMode::Stuck) => self.counter,
            Some(BumpMode::Jump) => self.counter.saturating_add(2),
            Some(BumpMode::Fall) => self.counter.saturating_sub(1),
            None => self.counter.saturating_add(1),
        };
        self.counter
    }

    /// The words of a record as the flash holds them.
    pub fn word(&self, addr: usize) -> [u8; 16] {
        self.words[addr]
    }

    pub fn non_blank(&self) -> usize {
        self.words.iter().filter(|w| **w != BLANK).count()
    }
}

/// One handle to the world for each of the three parts.
#[derive(Clone)]
pub struct Handle(Rc<RefCell<World>>);

pub fn share(w: &Rc<RefCell<World>>) -> (Handle, Handle, Handle) {
    (Handle(w.clone()), Handle(w.clone()), Handle(w.clone()))
}

impl Flash for Handle {
    fn geometry(&self) -> Geometry {
        Geometry { word_bytes: 16, page_bytes: 8192, page_count: 64 }
    }
    fn read_word(&self, addr: usize) -> Result<[u8; 16], FlashError> {
        self.0.borrow_mut().read(addr)
    }
    fn program_word(&mut self, addr: usize, word: [u8; 16]) -> Result<(), FlashError> {
        self.0.borrow_mut().program(addr, word)
    }
    fn erase_page(&mut self, page: usize) -> Result<(), FlashError> {
        self.0.borrow_mut().erase_page(page)
    }
}

impl Anchor for Handle {
    fn read(&self) -> u32 {
        self.0.borrow_mut().anchor()
    }
    fn bump(&mut self) -> u32 {
        self.0.borrow_mut().bump()
    }
}

impl Retained for Handle {
    fn get(&self, register: Register) -> u32 {
        self.0.borrow_mut().get(register)
    }
    fn set(&mut self, register: Register, value: u32) {
        self.0.borrow_mut().set(register, value)
    }
}

pub use solo_store::SoloStore;

pub type Solo = SoloStore<Handle, Handle, Handle>;

/// Power came back and the board started.
pub fn restart(w: &Rc<RefCell<World>>, rdp_level: u8) -> Solo {
    w.borrow_mut().restart();
    let (f, a, r) = share(w);
    SoloStore::open(f, a, r, rdp_level)
}

pub fn world() -> Rc<RefCell<World>> {
    Rc::new(RefCell::new(World::new()))
}

pub fn identity(seed: u8) -> Identity {
    Identity { board_id: [seed; 32], admin_hash: [seed.wrapping_add(1); 32], rdp_level: 0, generation: 0, a_hw: 0 }
}

pub fn blob(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + 3) as u8).collect()
}

pub fn schedule() -> Schedule {
    let mut entries = [None; MAX_FORKS];
    entries[0] = Some(ForkEntry { epoch: 0, version: [1, 0, 0, 1], slot_ms: 12_000, slots_per_epoch: 32, pq: true });
    Schedule { entries }
}

pub fn board() -> BoardRecord {
    BoardRecord { tombstones: [None; K_TOMB], schedule: schedule(), ceilings: [0; K_MAX] }
}

pub fn item(k: u8) -> KeyItem {
    KeyItem {
        pubkey: PublicKey { p: [k; 20], root: [k.wrapping_add(1); 20] },
        b: 23,
        range: LeafRange { lo: GENERAL_START, hi: 1 << 23 },
        vrf_root: [k.wrapping_add(2); 40],
        network: Network { genesis_validators_root: [k.wrapping_add(3); 32], chain_id: 1, genesis_time: 2 },
        sealed_seed: [k.wrapping_add(4); 64],
        sealed_prf: [k.wrapping_add(5); 64],
        sealed_vrf: [k.wrapping_add(6); 64],
    }
}

/// The record of a key that has signed `step` leaves.
pub fn record(lo: u32, step: u32) -> KeyRecord {
    let mut r = KeyRecord::new(lo);
    r.next_leaf = lo + step;
    r.marks.block_slot_next = step as u64 * 12;
    r.marks.att_target_next = step as u64 * 8;
    r.marks.att_source_min = step as u64 * 8 - u64::from(step > 0);
    r.marks.prefs_slot_next = step as u64 * 32;
    r.marks.ptc_slot_next = step as u64 * 16;
    // An unfreeze after each: an `Active` record is never `F` past its base.
    (r.anomalies, r.anomaly_base) = (step / 10, step / 10);
    r
}

pub fn pubkey_hash(pk: &PublicKey) -> [u8; 32] {
    let mut h = [0; 32];
    keccak256::shake256(&[&pk.p, &pk.root], &mut h);
    h
}

/// The record of a cold copy that has signed nothing.
pub fn cold(lo: u32) -> KeyRecord {
    let mut r = KeyRecord::new(lo);
    r.phase = Phase::Cold;
    r
}

/// A saved copy of the world: the flash, the registers, the counter and the step count.
#[derive(Clone)]
pub struct Snap {
    pub words: Vec<[u8; 16]>,
    pub regs: [u32; 4],
    pub counter: u32,
    pub steps: u64,
    pub log_len: usize,
}

impl World {
    pub fn snap(&self) -> Snap {
        Snap { words: self.words.clone(), regs: self.regs, counter: self.counter, steps: self.steps, log_len: self.log.len() }
    }

    pub fn restore(&mut self, s: &Snap) {
        self.words.clone_from(&s.words);
        self.unreadable.iter_mut().for_each(|u| *u = false);
        self.blank_now.iter_mut().for_each(|b| *b = false);
        self.regs = s.regs;
        self.counter = s.counter;
        self.steps = s.steps;
        self.log.truncate(s.log_len);
        self.dead = false;
        self.cut = None;
        self.read_faults.clear();
        self.numbered_faults.clear();
        self.program_faults = None;
    }

    /// The next `n` programs fail with power on, nothing written.
    pub fn fail_programs(&mut self, n: u32) {
        self.program_faults = Some(n);
    }

    /// Steps of each kind since the snapshot, in order.
    pub fn since(&self, s: &Snap) -> Vec<StepKind> {
        self.log[s.log_len..].to_vec()
    }
}

/// Opens the store on the world as it is: no restart, a cut may be armed.
pub fn open(w: &Rc<RefCell<World>>, rdp_level: u8) -> Solo {
    let (f, a, r) = share(w);
    SoloStore::open(f, a, r, rdp_level)
}

/// After a cut boot, `idle` must show the wait before a commit; the 600 s erase wait is left alone.
pub fn after_cut(s: &mut Solo) {
    let wait = s.pacing().1;
    if wait > 0 {
        s.idle(wait);
    }
}

