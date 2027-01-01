//! In-memory word/page flash for the host tests:
//! a byte array with 0xFF as erased, 128-bit words, configurable pages.
//!
//! Fault models (the hal-mem knobs the tests use):
//! * the FUSE: power goes at the `n`-th next RECORD append (one append =
//!   one fuse write) — during it (the record is lost, nothing
//!   written) or right after it (the record landed);
//! * the WRITE FAULT: the `n`-th next record append fails with power
//!   on, atomically (the words land or they do not), transient or
//!   permanent;
//! * the TORN PROGRAM: the `k`-th next word program leaves
//!   ARBITRARY bytes, deterministic from a seed, and returns `PowerLoss`
//!   ("prefix programmed, the rest 0xFF" is one named fixture, `Tear`); a
//!   torn word is caught by the record's own integrity check, not by ECC;
//! * the ERASE CUT: the next page erase stops at word `k`, the rest
//!   of the page becomes seeded garbage, `PowerLoss` returns;
//! * the READ FAULT: every read raises `EccNmi` until cleared.
//!
//! `power_stable` disarms the fuse (a power transition), as in 1970460.

use alloc::vec;
use alloc::vec::Vec;
use hal::{Flash, FlashError, Geometry};

/// A failed write with power on (`Err(WriteFault)`). Writes are ATOMIC:
/// flash holds the old value or the new one, never a mix (a torn write is
/// outside this model — see the torn-program knob). With `Ok`, the three
/// outcomes of a write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteFault {
    /// Err, and the write DID land (else: Err, nothing written).
    pub lands: bool,
    /// Every later write fails the same way (else: transient, the next
    /// write is Ok).
    pub permanent: bool,
}

/// How the torn word's bytes look: ARBITRARY bytes from
/// a seed are the model; "the intended word's low half programmed, the
/// rest 0xFF" is one named fixture inside that set, not the model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tear {
    /// Arbitrary bytes, deterministic from the seed: the same seed gives
    /// the same bytes, two different seeds differ.
    Seeded(u64),
    /// The named fixture: the intended word's first 8 bytes programmed,
    /// the rest erased (power left mid-word).
    Prefix,
}

#[derive(Clone, Debug)]
pub struct MemFlash {
    bytes: Vec<u8>,
    page_bytes: usize,
    page_count: usize,
    /// `Some((n, lands))`: the next `n` record appends succeed, the one
    /// after fails with power loss (`lands`: the record lands first).
    fuse: Option<(u32, bool)>,
    /// The word-program tear, armed: the `at`-th next `program_word` call
    /// (0 = the next one) fails torn per `tear`.
    tear: Option<(u32, Tear)>,
    /// The erase cut, armed: the `page`-th next `erase_page` (0 = the next
    /// one) stops after `at` words, the rest of the page becomes garbage
    /// from the seed (the garbage mode) or reads `EccNmi` (its EccNmi
    /// mode, `(page, at, None)`).
    erase_cut: Option<(u32, u32, u64, bool)>,
    /// Word-level read faults (an `EccNmi` on a chosen
    /// word): these word indices read `EccNmi` until cleared — damage at
    /// a position, not a dead read path (that is `read_fault`).
    word_faults: Vec<usize>,
    /// A power-on fault on the next `erase_page` (the compaction
    /// paths), per `WriteFault` (`lands`: the erase happened anyway).
    erase_fault: Option<WriteFault>,
    /// The `at`-th next `program_word` LANDS WRONG (byte 4 flipped): the
    /// word reads back different from what was programmed.
    landed_wrong: Option<u32>,
    /// Read fault: every read raises `EccNmi` until cleared.
    read_fault: bool,
    /// Write fault, armed: the `n`-th next record append fails per `f`.
    fault: Option<(u32, WriteFault)>,
    /// A permanent write fault that has fired: every later write fails.
    broken: Option<WriteFault>,
    pub writes: u64,
    /// Record appends that returned `Err` with power on (fault fired).
    pub write_faults: u64,
    /// `erase_page` calls so far — the wear counter
    /// the 2-compaction cap test reads (2 compactions = 2·S pages).
    pub erases: u64,
    /// Retention damage an erase cannot clear — every erase of
    /// `page` re-injects a word fault at its word `at` (a damaged word
    /// at that position forever: the damaged-word model).
    sticky: Option<(u32, u32)>,
}

impl Default for MemFlash {
    /// The default layout: 30 pages of 8 KiB (240 KB),
    /// 128-bit words. hal-mem stays
    /// geometry-parametric; this default is one a smaller store could use;
    /// the store here sets its own.
    fn default() -> Self {
        MemFlash::with_geometry(8192, 30)
    }
}

impl MemFlash {
    /// A flash of `page_count` pages of `page_bytes` bytes (a whole number
    /// of 16-byte words), all erased.
    pub fn with_geometry(page_bytes: usize, page_count: usize) -> Self {
        assert!(page_bytes > 0 && page_bytes % 16 == 0 && page_count > 0, "geometry must be whole words");
        MemFlash {
            bytes: vec![0xFF; page_bytes * page_count],
            page_bytes,
            page_count,
            fuse: None,
            tear: None,
            erase_cut: None,
            word_faults: Vec::new(),
            erase_fault: None,
            landed_wrong: None,
            read_fault: false,
            fault: None,
            broken: None,
            writes: 0,
            write_faults: 0,
            erases: 0,
            sticky: None,
        }
    }

    /// TEST/SEAM: the stored bytes of one word, ignoring read faults (the
    /// ground-truth probe).
    pub fn word_bytes(&self, addr: usize) -> [u8; 16] {
        let mut w = [0u8; 16];
        w.copy_from_slice(&self.bytes[addr * 16..addr * 16 + 16]);
        w
    }

    /// Arm the fuse: power goes at the `n`-th next record append (0 = the
    /// next one), during it (the append is lost).
    pub fn arm_fuse(&mut self, writes_before_loss: u32) {
        self.fuse = Some((writes_before_loss, false));
    }
    /// Like [`Self::arm_fuse`], but the failing append lands first.
    pub fn arm_fuse_landing(&mut self, writes_before_loss: u32) {
        self.fuse = Some((writes_before_loss, true));
    }
    pub fn disarm_fuse(&mut self) {
        self.fuse = None;
    }
    pub fn fuse_armed(&self) -> bool {
        self.fuse.is_some()
    }
    /// Arm the torn program: the `at`-th next `program_word` call (0 = the
    /// next one) fails per `tear` — arbitrary seeded bytes or the prefix
    /// fixture — and returns `PowerLoss`.
    pub fn arm_tear(&mut self, at: u32, tear: Tear) {
        self.tear = Some((at, tear));
    }
    /// Arm the erase cut (the garbage mode): the next `erase_page` (the
    /// 0-th) erases only its first `at` words, the rest becomes garbage
    /// from the seed, and it returns `PowerLoss` (partially erased words
    /// are unreliable — they read as torn or garbage the record check
    /// skips, never fatal).
    pub fn arm_erase_cut(&mut self, at: u32, seed: u64) {
        self.erase_cut = Some((0, at, seed, false));
    }
    /// The same, on the `page`-th next `erase_page` (a power loss at
    /// EACH page erase of the S-page segment erase).
    pub fn arm_erase_cut_page(&mut self, page: u32, at: u32, seed: u64) {
        self.erase_cut = Some((page, at, seed, false));
    }
    /// EccNmi mode: the `page`-th next `erase_page` erases only its
    /// first `at` words, the rest of the page reads `EccNmi`, and it
    /// returns `PowerLoss`.
    pub fn arm_erase_cut_eccnmi(&mut self, page: u32, at: u32) {
        self.erase_cut = Some((page, at, 0, true));
    }
    /// An EccNmi injection on a chosen word — `addr` reads `EccNmi`
    /// (a damaged word at a position) until cleared.
    /// Arm the retention damage that survives
    /// erases — every erase of `page` leaves its word `at` reading
    /// EccNmi. The smallest knob that keeps a log unclean across a
    /// successful compaction (REPORT names it).
    pub fn arm_erase_sticky(&mut self, page: u32, at: u32) {
        self.sticky = Some((page, at));
    }

    pub fn inject_word_fault(&mut self, addr: usize) {
        self.word_faults.push(addr);
    }
    pub fn clear_word_faults(&mut self) {
        self.word_faults.clear();
    }
    /// A power-on fault on the next `erase_page` (the compaction
    /// paths), per `f` (`lands`: the erase happened anyway; permanent:
    /// every later erase fails — "a page that never erases").
    pub fn arm_erase_fault(&mut self, f: WriteFault) {
        self.erase_fault = Some(f);
    }
    /// The `at`-th next `program_word` lands its word WRONG
    /// (byte 4 flipped) — the read-back sees different bytes than were
    /// programmed.
    pub fn arm_landed_wrong(&mut self, at: u32) {
        self.landed_wrong = Some(at);
    }
    /// TEST: every subsequent read answers `EccNmi` until
    /// [`MemFlash::clear_read_fault`]. Proves a faulted read is refused
    /// upstream, never read as erased.
    pub fn inject_read_fault(&mut self) {
        self.read_fault = true;
    }
    pub fn clear_read_fault(&mut self) {
        self.read_fault = false;
    }
    /// Write fault: the `n`-th next record append (0 = the next one)
    /// fails per `f`. Panics on broken flash (a fired permanent fault):
    /// every append already fails, so the new fault would be silently
    /// dropped.
    pub fn arm_write_fault(&mut self, n: u32, f: WriteFault) {
        assert!(self.broken.is_none(), "arm_write_fault on broken flash (a permanent fault fired: {:?})", self.broken);
        self.fault = Some((n, f));
    }
    /// Clear an armed write fault that has not fired (a fired permanent one
    /// stays: the flash is broken).
    pub fn disarm_write_fault(&mut self) {
        self.fault = None;
    }
    /// TEST ONLY (`ablation`): write a word over programmed flash — no
    /// erase check, no fault model, no counter. The entry-tear corruption
    /// (a re-CRC'd word: the record stays, its entry fails its own check)
    /// needs it; nothing in a real flow may call it.
    #[cfg(feature = "ablation")]
    pub fn overwrite_word(&mut self, addr: usize, word: [u8; 16]) {
        self.bytes[addr * 16..addr * 16 + 16].copy_from_slice(&word);
    }

    /// The torn word's 16 bytes, deterministic from the seed (the same seed
    /// gives the same bytes; different seeds differ).
    fn torn_bytes(seed: u64) -> [u8; 16] {
        let mut w = [0u8; 16];
        let mut s = seed;
        for b in w.iter_mut() {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut x = s;
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *b = (x ^ (x >> 31)) as u8;
        }
        w
    }

    /// One word program, no fault models except the TEAR (word level) and
    /// Landed wrong: the erase check, then the bytes, then an armed
    /// knob may strike.
    fn program_one(&mut self, addr: usize, mut word: [u8; 16]) -> Result<(), FlashError> {
        if self.bytes[addr * 16..addr * 16 + 16].iter().any(|&b| b != 0xFF) {
            return Err(FlashError::NotErased);
        }
        if let Some(0) = self.landed_wrong {
            self.landed_wrong = None;
            word[4] ^= 1;
        } else if let Some(n) = self.landed_wrong {
            self.landed_wrong = Some(n - 1);
        }
        if let Some((0, tear)) = self.tear {
            self.tear = None;
            let torn = match tear {
                Tear::Seeded(seed) => Self::torn_bytes(seed),
                Tear::Prefix => {
                    let mut w = [0xFF; 16];
                    w[..8].copy_from_slice(&word[..8]);
                    w
                }
            };
            self.bytes[addr * 16..addr * 16 + 16].copy_from_slice(&torn);
            return Err(FlashError::PowerLoss);
        }
        if let Some((n, tear)) = self.tear {
            self.tear = Some((n - 1, tear));
        }
        self.bytes[addr * 16..addr * 16 + 16].copy_from_slice(&word);
        Ok(())
    }

    /// `Err` when THIS record append fails (the fuse blows, or a write
    /// fault fires); the fuse goes FIRST (a power loss on a faulted
    /// append leaves the fault armed, unconsumed). `lands` says whether
    /// the record still lands despite the error.
    fn tick(&mut self) -> Result<(), (bool, FlashError)> {
        match self.fuse {
            Some((0, lands)) => {
                let lands = lands;
                self.disarm_fuse();
                return Err((lands, FlashError::PowerLoss));
            }
            Some((n, lands)) => self.fuse = Some((n - 1, lands)),
            None => {}
        }
        let fault = match (self.broken, self.fault) {
            (Some(f), _) | (None, Some((0, f))) => {
                self.fault = None;
                self.broken = f.permanent.then_some(f);
                Some(f)
            }
            (None, Some((n, f))) => {
                self.fault = Some((n - 1, f));
                None
            }
            (None, None) => None,
        };
        match fault {
            Some(f) => {
                self.write_faults += 1;
                Err((f.lands, FlashError::WriteFault))
            }
            None => Ok(()),
        }
    }
}

impl Flash for MemFlash {
    fn geometry(&self) -> Geometry {
        Geometry { word_bytes: 16, page_bytes: self.page_bytes, page_count: self.page_count }
    }

    fn read_word(&self, addr: usize) -> Result<[u8; 16], FlashError> {
        if self.read_fault || self.word_faults.contains(&addr) {
            return Err(FlashError::EccNmi);
        }
        Ok(self.word_bytes(addr))
    }

    fn program_word(&mut self, addr: usize, word: [u8; 16]) -> Result<(), FlashError> {
        self.program_one(addr, word)
    }

    /// ONE record append (one append = one fuse write): the fault
    /// models tick once for the whole record — atomic for the fuse and the
    /// write fault (the record lands or it does not, never a mix); an armed
    /// tear may still strike mid-record, leaving the prefix words and a
    /// torn word (the reader skips the record). All words are checked
    /// erased before the first lands (NotErased is atomic too).
    fn program_record(&mut self, addr: usize, words: &[[u8; 16]]) -> Result<(), FlashError> {
        let t = self.tick();
        let land = t.is_ok() || t.is_err_and(|(lands, _)| lands);
        if !land {
            // The append failed before its first word: nothing is written
            // (the fuse cut it, or a non-landing write fault fired).
            return match t {
                Err((_, e)) => Err(e),
                Ok(()) => Ok(()),
            };
        }
        // The record may land whole: every word must be erased first.
        for i in 0..words.len() {
            if self.bytes[(addr + i) * 16..(addr + i) * 16 + 16].iter().any(|&b| b != 0xFF) {
                return Err(FlashError::NotErased);
            }
        }
        for (i, w) in words.iter().enumerate() {
            // A tear armed for this word leaves the prefix programmed, a
            // torn word, and `PowerLoss` — a torn record the reader skips.
            self.program_one(addr + i, *w)?;
        }
        self.writes += 1;
        match t {
            Err((_, e)) => Err(e),
            Ok(()) => Ok(()),
        }
    }

    fn erase_page(&mut self, page: usize) -> Result<(), FlashError> {
        let wpp = self.geometry().words_per_page();
        let base = page * wpp;
        // A power-on fault on the erase (the compaction paths),
        // with `lands` as for records.
        // An erased page has no retention damage: its injected word
        // faults clear with it (the erase is what the cleaning uses).
        let cleared: Vec<usize> = self
            .word_faults
            .iter()
            .copied()
            .filter(|&a| (base..base + wpp).contains(&a))
            .collect();
        self.word_faults.retain(|a| !(base..base + wpp).contains(a));
        let _ = cleared;
        if let Some(f) = self.erase_fault.take() {
            if f.permanent {
                self.erase_fault = Some(f);
            }
            if !f.lands {
                return Err(FlashError::WriteFault);
            }
            self.bytes[base * 16..(base + wpp) * 16].fill(0xFF);
            return Err(FlashError::WriteFault);
        }
        if let Some((cut_page, at, seed, eccnmi)) = self.erase_cut {
            if cut_page == 0 {
                self.erase_cut = None;
                for i in 0..at as usize {
                    self.bytes[(base + i) * 16..(base + i) * 16 + 16].fill(0xFF);
                }
                if eccnmi {
                    // EccNmi mode: the rest of the page reads EccNmi.
                    for i in at as usize..wpp {
                        self.word_faults.push(base + i);
                    }
                } else {
                    for i in at as usize..wpp {
                        let g = Self::torn_bytes(seed.wrapping_add(i as u64));
                        self.bytes[(base + i) * 16..(base + i) * 16 + 16].copy_from_slice(&g);
                    }
                }
                return Err(FlashError::PowerLoss);
            }
            self.erase_cut = Some((cut_page - 1, at, seed, eccnmi));
        }
        self.bytes[base * 16..(base + wpp) * 16].fill(0xFF);
        self.erases += 1;
        // The damage the erase cannot clear.
        if let Some((p, at)) = self.sticky {
            if p as usize == page {
                self.word_faults.push(base + at as usize);
            }
        }
        Ok(())
    }

    /// Power went away and came back: the fuse (a cut mid-append-sequence)
    /// does not survive the transition. An armed write fault does (a fired
    /// permanent one is broken flash), as in 1970460.
    fn power_stable(&mut self) {
        self.disarm_fuse()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(b: u8) -> [u8; 16] {
        [b; 16]
    }

    /// Round trip: erased reads 0xFF, a word programs, reads back; a page
    /// erases back to 0xFF.
    #[test]
    fn reads_programs_and_erases_round_trip() {
        let mut f = MemFlash::with_geometry(64, 2);
        assert_eq!(f.read_word(0).unwrap(), w(0xFF));
        f.program_word(0, w(1)).unwrap();
        assert_eq!(f.read_word(0).unwrap(), w(1));
        assert_eq!(f.read_word(1).unwrap(), w(0xFF));
        f.erase_page(0).unwrap();
        assert_eq!(f.read_word(0).unwrap(), w(0xFF));
    }

    /// Programming a non-erased word is `NotErased` and leaves the
    /// word unchanged; the record append checks its whole range before the
    /// first word lands (atomic: a range with one programmed word writes
    /// nothing).
    #[test]
    fn non_erased_program_is_refused_unchanged() {
        let mut f = MemFlash::with_geometry(64, 2);
        f.program_word(2, w(7)).unwrap();
        assert_eq!(f.program_word(2, w(9)), Err(FlashError::NotErased));
        assert_eq!(f.read_word(2).unwrap(), w(7));
        // Record append over a programmed word: nothing lands.
        assert_eq!(f.program_record(1, &[w(1), w(2), w(7)]), Err(FlashError::NotErased));
        assert_eq!(f.read_word(1).unwrap(), w(0xFF));
        assert_eq!(f.read_word(3).unwrap(), w(0xFF));
    }

    /// A torn program leaves ARBITRARY bytes, deterministic
    /// from a seed, then returns PowerLoss. Two different seeds give
    /// different torn bytes; the same seed gives the same bytes.
    #[test]
    fn torn_program_leaves_seeded_arbitrary_bytes() {
        let torn = |seed: u64| {
            let mut f = MemFlash::with_geometry(64, 2);
            f.arm_tear(1, Tear::Seeded(seed));
            assert_eq!(f.program_record(0, &[w(3), w(4)]), Err(FlashError::PowerLoss));
            // The word before the tear landed; the torn word is garbage;
            // the rest is still erased.
            assert_eq!(f.read_word(0).unwrap(), w(3));
            (f.read_word(1).unwrap(), f.read_word(2).unwrap())
        };
        let (a, rest) = torn(11);
        assert_ne!(a, w(4), "arbitrary bytes, not the intended word");
        assert_ne!(a, w(0xFF), "not simply erased either");
        assert_eq!(rest, w(0xFF), "the words after the tear were never programmed");
        let (b, _) = torn(12);
        assert_ne!(a, b, "two different seeds give different torn bytes");
        assert_eq!(a, torn(11).0, "the same seed gives the same bytes");
    }

    /// "Prefix programmed, the rest 0xFF" is one NAMED fixture of the
    /// torn set, not the model.
    #[test]
    fn torn_prefix_fixture_is_the_intended_low_half() {
        let mut f = MemFlash::with_geometry(64, 2);
        f.arm_tear(1, Tear::Prefix);
        let word = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        assert_eq!(f.program_record(0, &[w(0xAA), word]), Err(FlashError::PowerLoss));
        assert_eq!(f.read_word(0).unwrap(), w(0xAA));
        let mut want = [0xFF; 16];
        want[..8].copy_from_slice(&word[..8]);
        assert_eq!(f.read_word(1).unwrap(), want);
    }

    /// ECC-fault injection on reads: every read raises EccNmi until
    /// cleared (a fault is never "erased").
    #[test]
    fn injected_read_fault_is_ecc_nmi_until_cleared() {
        let mut f = MemFlash::with_geometry(64, 2);
        f.program_word(0, w(1)).unwrap();
        f.inject_read_fault();
        assert_eq!(f.read_word(0), Err(FlashError::EccNmi));
        assert_eq!(f.read_word(1), Err(FlashError::EccNmi));
        f.clear_read_fault();
        assert_eq!(f.read_word(0).unwrap(), w(1));
    }

    /// One record append counts as ONE fuse write — the fuse
    /// cuts at the whole record (nothing written, `PowerLoss`), never
    /// mid-record, and a landing fuse lands the whole record first.
    #[test]
    fn one_record_append_is_one_fuse_write() {
        let mut f = MemFlash::with_geometry(64, 2);
        f.arm_fuse(0);
        assert_eq!(f.program_record(0, &[w(1), w(2), w(3)]), Err(FlashError::PowerLoss));
        assert_eq!(f.read_word(0).unwrap(), w(0xFF), "lost: nothing of the record landed");
        assert_eq!((f.writes, f.fuse_armed()), (0, false));
        let mut f = MemFlash::with_geometry(64, 2);
        f.arm_fuse_landing(0);
        assert_eq!(f.program_record(0, &[w(1), w(2), w(3)]), Err(FlashError::PowerLoss));
        assert_eq!((f.read_word(0).unwrap(), f.read_word(2).unwrap()), (w(1), w(3)));
        assert_eq!(f.writes, 1, "landed: the whole record, one write");
        // Two more appends: the first Ok, the second loses power.
        let mut f = MemFlash::with_geometry(64, 2);
        f.arm_fuse(1);
        assert!(f.program_record(0, &[w(1)]).is_ok());
        assert_eq!(f.program_record(1, &[w(2)]), Err(FlashError::PowerLoss));
        assert_eq!(f.read_word(1).unwrap(), w(0xFF));
        // power_stable disarms an unblown fuse.
        let mut f = MemFlash::with_geometry(64, 2);
        f.arm_fuse(5);
        Flash::power_stable(&mut f);
        assert!(!f.fuse_armed());
        assert!(f.program_record(0, &[w(1)]).is_ok());
    }

    /// `arm_fuse` arms a LOST append even after an earlier
    /// `arm_fuse_landing` (nearest wrong rule: the landing flag survives a
    /// re-arm, so the "lost" append lands).
    #[test]
    fn arm_fuse_after_arm_fuse_landing_loses_the_write() {
        let mut f = MemFlash::with_geometry(64, 2);
        f.arm_fuse_landing(3);
        f.arm_fuse(0);
        assert_eq!(f.program_record(0, &[w(5)]), Err(FlashError::PowerLoss));
        assert_eq!(f.read_word(0).unwrap(), w(0xFF), "the append must be lost");
        assert_eq!(f.writes, 0);
    }

    /// Each append is Ok, Err with nothing written, or
    /// Err that landed, and atomic (old or new); transient: the next append
    /// is Ok; permanent: every later append fails the same way (nearest
    /// wrong rule: an Err append is never written, or a permanent fault
    /// heals).
    #[test]
    fn write_fault_outcomes_and_kinds() {
        for (lands, permanent) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut f = MemFlash::with_geometry(64, 2);
            f.program_record(0, &[w(1)]).unwrap();
            f.arm_write_fault(0, WriteFault { lands, permanent });
            assert_eq!(f.program_record(1, &[w(2)]), Err(FlashError::WriteFault));
            assert_eq!(f.read_word(1).unwrap(), w(if lands { 2 } else { 0xFF }), "{lands} {permanent}");
            f.disarm_write_fault();
            let r = f.program_record(2, &[w(3)]);
            assert_eq!(r.is_err(), permanent, "{lands} {permanent}");
            assert_eq!(f.read_word(2).unwrap(), w(if !permanent || lands { 3 } else { 0xFF }));
            assert_eq!(f.program_record(3, &[w(4)]).is_err(), permanent);
            let all = !permanent || lands;
            assert_eq!(f.read_word(3).unwrap(), w(if all { 4 } else { 0xFF }), "atomic record");
            assert_eq!(f.write_faults, if permanent { 3 } else { 1 });
        }
    }

    /// A fuse and a write fault armed for the same append: the
    /// power loss wins and the fault is NOT consumed (flash not broken, no
    /// fault counted, still armed: the next append takes it). Nearest wrong
    /// rule: the fault is consumed before the fuse, so the power loss eats
    /// it.
    #[test]
    fn power_loss_on_a_faulted_write_leaves_the_fault_armed() {
        for permanent in [true, false] {
            let mut f = MemFlash::with_geometry(64, 2);
            f.arm_fuse(0);
            f.arm_write_fault(0, WriteFault { lands: false, permanent });
            assert_eq!(f.program_record(0, &[w(1)]), Err(FlashError::PowerLoss));
            assert_eq!((f.broken, f.write_faults), (None, 0), "permanent {permanent}");
            assert_eq!(f.fault, Some((0, WriteFault { lands: false, permanent })));
            assert_eq!(f.program_record(0, &[w(2)]), Err(FlashError::WriteFault));
            assert_eq!(f.write_faults, 1);
        }
    }

    /// Arming a fault on broken flash panics (nearest wrong
    /// rule: the new fault is silently discarded by the broken flash's
    /// next append).
    #[test]
    #[should_panic(expected = "arm_write_fault on broken flash")]
    fn arm_write_fault_on_broken_flash_panics() {
        let mut f = MemFlash::with_geometry(64, 2);
        f.arm_write_fault(0, WriteFault { lands: false, permanent: true });
        assert_eq!(f.program_record(0, &[w(1)]), Err(FlashError::WriteFault));
        f.arm_write_fault(0, WriteFault { lands: true, permanent: false });
    }

    /// The erase cut — the next erase stops at word `at`, the rest of
    /// the page becomes seeded garbage (partially erased: unreliable, read
    /// as torn by the record check), and it returns `PowerLoss`.
    #[test]
    fn erase_cut_leaves_prefix_erased_rest_garbage() {
        let mut f = MemFlash::with_geometry(64, 2);
        f.program_record(0, &[w(1), w(2), w(3), w(4)]).unwrap();
        f.arm_erase_cut(2, 9);
        assert_eq!(f.erase_page(0), Err(FlashError::PowerLoss));
        assert_eq!(f.read_word(0).unwrap(), w(0xFF), "erased prefix");
        assert_eq!(f.read_word(1).unwrap(), w(0xFF), "erased prefix");
        assert_eq!(f.read_word(2).unwrap(), MemFlash::torn_bytes(11), "garbage from the seed");
        assert_eq!(f.read_word(3).unwrap(), MemFlash::torn_bytes(12), "garbage from the seed");
    }
}
