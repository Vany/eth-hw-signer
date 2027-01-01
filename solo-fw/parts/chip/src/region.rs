//! The store's flash region, 0x080C_0000..0x0814_0000 (RM0456 chapter 7):
//! bank 1 pages 96..=127 and bank 2 pages 0..=31, one range of 32 768 words.
//! It implements `hal::Flash`: a word with a double ECC error reads as
//! `EccNmi` instead of crashing, a program or erase that fails is
//! `WriteFault`.
//!
//! Every program and erase goes through [`gate`]: nothing here reaches flash
//! outside the region, and the option bytes, a mass erase and the bank swap
//! are never touched.
//!
//! [`Region::take`] makes the region non-cacheable with an MPU region
//! (ARMv8-M): the ICACHE also caches data reads from flash (RM0456 8.4.6),
//! and a read-back must come from the array.
//!
//! The guarded read and the NMI handler run from RAM (`.data` is copied at
//! start): a weak bit in their own code would otherwise make every word look
//! unreadable, and a double error there resets the board.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use cortex_m_rt::exception;
use embassy_stm32::pac::flash::regs::{Eccr, Nscr, Nssr};
use embassy_stm32::pac::{FLASH, RCC};
use hal::{Flash, FlashError, Geometry};

use crate::map;

/// Every error bit of NSSR (OPERR, PROGERR, WRPERR, PGAERR, SIZERR, PGSERR,
/// OPTWERR), write 1 to clear; EOP is not an error.
const NSSR_ERROR: u32 = 0x20FA;
const FLASH_UNLOCK1: u32 = 0x4567_0123;
const FLASH_UNLOCK2: u32 = 0xCDEF_89AB;
/// 50 ms in SysTick ticks at 160 MHz: the bound of every flash wait.
const WAIT_TICKS: u32 = 8_000_000;
/// Reads per guarded access before it answers `EccNmi` (RM0456 7.3.2).
const READ_ATTEMPTS: usize = 3;

/// What the guarded read is reading, for the NMI handler; `HIT` is the double error it recorded.
static READING: AtomicBool = AtomicBool::new(false);
static TARGET: AtomicUsize = AtomicUsize::new(0);
static COMPANION: AtomicUsize = AtomicUsize::new(0);
static HIT: AtomicBool = AtomicBool::new(false);
/// FLASH_ECCR as the last attempt's target read found it, before its flags were cleared: for a printout.
static LAST_ECCR: AtomicU32 = AtomicU32::new(0);

/// The store's flash region. Only [`Region::take`] makes one, once.
pub struct Region {
    _private: (),
}

/// The one door of every program and erase: the `len` bytes from `addr` lie inside the region.
/// Only then are the flash registers unlocked and the old error bits cleared.
fn gate(addr: usize, len: usize) -> Result<(), FlashError> {
    if !map::in_region(addr, len) || !unlock() {
        return Err(FlashError::WriteFault);
    }
    clear_errors();
    Ok(())
}

/// Clear ECCC and ECCD, both write 1 to clear (FLASH_ECCR). Inlined into its callers, which lie in RAM.
#[link_section = ".data.guarded"]
#[inline(always)]
fn clear_ecc_flags() {
    FLASH.eccr().modify(|w| {
        w.set_eccc(true);
        w.set_eccd(true);
    });
    // SAFETY: a barrier: the clear reaches the register before the next flash read starts.
    unsafe { asm!("dsb", options(nostack, preserves_flags)) };
}

/// Whether ECCR's address fields name the word at `addr`.
#[link_section = ".data.guarded"]
#[inline(never)]
fn eccr_names(eccr: Eccr, addr: usize) -> bool {
    map::ecc_names(eccr.addr_ecc(), eccr.bk_ecc(), eccr.sysf_ecc(), addr)
}

/// System reset from RAM (AIRCR: the key and `SYSRESETREQ`, ARMv8-M ARM):
/// `SCB::sys_reset` lies in flash.
#[link_section = ".data.guarded"]
#[inline(never)]
fn sys_reset() -> ! {
    // SAFETY: the one documented write that requests a system reset.
    unsafe { (*cortex_m::peripheral::SCB::PTR).aircr.write(0x05FA_0004) };
    loop {}
}

/// One volatile read of each 32-bit word of the 128-bit flash word at `addr`. Inlined into the guarded read.
#[link_section = ".data.guarded"]
#[inline(always)]
fn read_four(addr: usize) -> [u32; 4] {
    let mut words = [0u32; 4];
    // SAFETY: four aligned 32-bit reads of one flash word; the ECC check runs on the 128-bit line (RM0456 7.3.2).
    unsafe {
        for (i, word) in words.iter_mut().enumerate() {
            *word = core::ptr::read_volatile((addr + i * 4) as *const u32);
        }
        asm!("dsb", "isb", options(nostack, preserves_flags));
    }
    words
}

/// A double ECC error on a flash read (ECCD), or the clock security system (CSSF).
// SAFETY: the handler touches only statics and chip registers, and resets the board; it must be `unsafe` for cortex-m-rt.
#[link_section = ".data.guarded"]
#[exception]
unsafe fn NonMaskableInt() {
    // The crystal is gone: nothing goes on, a guarded read neither.
    if RCC.cifr().read().cssf() {
        sys_reset();
    }
    let eccr = FLASH.eccr().read();
    if eccr.eccd() {
        // RM0456 7.3.2: a second read of a failing address may report nothing, so the hit is recorded here.
        if READING.load(Ordering::SeqCst)
            && (eccr_names(eccr, TARGET.load(Ordering::SeqCst)) || eccr_names(eccr, COMPANION.load(Ordering::SeqCst)))
        {
            HIT.store(true, Ordering::SeqCst);
            LAST_ECCR.store(eccr.0, Ordering::SeqCst);
            clear_ecc_flags();
            return;
        }
        // A double error in the code itself, or outside a guarded read: nothing may go on.
        sys_reset();
    }
    // No flag: the guarded read had already cleared it.
}

impl Region {
    /// The four 32-bit words of the flash word at `target`, read with
    /// `companion` first (RM0456 7.3.2): the companion puts something else
    /// into the flash interface's buffer, so a target read that fails is
    /// reported instead of served from the buffer.
    #[link_section = ".data.guarded"]
    #[inline(never)]
    pub fn read_guarded(&self, target: usize, companion: usize) -> Result<[u32; 4], FlashError> {
        if target.checked_add(map::WORD_BYTES).is_none() || companion.checked_add(map::WORD_BYTES).is_none() {
            return Err(FlashError::EccNmi);
        }
        TARGET.store(target, Ordering::SeqCst);
        COMPANION.store(companion, Ordering::SeqCst);
        for _ in 0..READ_ATTEMPTS {
            clear_ecc_flags();
            HIT.store(false, Ordering::SeqCst);
            READING.store(true, Ordering::SeqCst);
            let _ = read_four(companion);
            // A flag the companion left would hide an error of the target.
            clear_ecc_flags();
            HIT.store(false, Ordering::SeqCst);
            let words = read_four(target);
            let eccr = FLASH.eccr().read();
            if !HIT.load(Ordering::SeqCst) {
                LAST_ECCR.store(eccr.0, Ordering::SeqCst);
            }
            clear_ecc_flags();
            READING.store(false, Ordering::SeqCst);
            if HIT.load(Ordering::SeqCst) || eccr.eccd() {
                return Err(FlashError::EccNmi);
            }
            // A correction elsewhere may have hidden one of the target: read again.
            if !eccr.eccc() || eccr_names(eccr, target) {
                return Ok(words);
            }
        }
        Err(FlashError::EccNmi)
    }

    /// FLASH_ECCR as the last attempt's target read found it, flags included.
    pub fn last_eccr(&self) -> u32 {
        LAST_ECCR.load(Ordering::SeqCst)
    }

    /// Make `base..end` non-cacheable too, with another MPU region: `false` when the bounds are not multiples of 32,
    /// or no region is free. The same range again takes no second region.
    pub fn uncache(&self, base: usize, end: usize) -> bool {
        // SAFETY: programs one free MPU region over the range the caller names.
        unsafe { mpu_cover(base, end) }
    }
}

// MPU_RBAR, RLAR, CTRL and MAIR fields (ARMv8-M Architecture Reference Manual).
// AP = 0b00 is read-write for privileged code; 0b10 would be read-only, and a program would fault.
const RBAR_AP_PRIVILEGED_RW: u32 = 0b00 << 1;
const RBAR_XN: u32 = 1;
const RLAR_ATTR: u32 = 1 << 1;
const RLAR_EN: u32 = 1;
const CTRL_ENABLE: u32 = 1;
const CTRL_PRIVDEFENA: u32 = 1 << 2;
/// MAIR attribute 1: normal memory, inner and outer non-cacheable.
const MAIR_ATTR1: u32 = 0x44;

/// Program a free MPU region over `base..end`: normal memory, non-cacheable,
/// privileged read-write, execute-never. `PRIVDEFENA` keeps the default map
/// for everything else.
///
/// # Safety
///
/// The MPU register block is reached through `cortex_m::peripheral::MPU::PTR`
/// (`Peripherals::take()` is used up by the BSP's init); each access follows
/// the order the ARM requires, with the barriers.
unsafe fn mpu_cover(base: usize, end: usize) -> bool {
    let mpu = &*cortex_m::peripheral::MPU::PTR;
    if !map::mpu_fits(base, end) {
        return false;
    }
    let (rbar, rlar) = (base as u32 | RBAR_AP_PRIVILEGED_RW | RBAR_XN, (end - 1) as u32 & !0x1F | RLAR_ATTR | RLAR_EN);
    let regions = ((mpu._type.read() >> 8) & 0xFF) as usize;
    for region in 0..regions {
        mpu.rnr.write(region as u32);
        asm!("dsb", options(nostack, preserves_flags));
        if mpu.rlar.read() & RLAR_EN != 0 {
            // The same range once more would overlap itself, and an access to two regions faults.
            if mpu.rlar.read() == rlar && mpu.rbar.read() == rbar {
                return true;
            }
            continue;
        }
        mpu.mair[0].modify(|mair| mair & !(0xFF << 8) | MAIR_ATTR1 << 8);
        mpu.rbar.write(rbar);
        mpu.rlar.write(rlar);
        asm!("dsb", "isb", options(nostack, preserves_flags));
        return true;
    }
    false
}

impl Region {
    /// Make the region non-cacheable and give the one `Region`. `None` when
    /// the MPU is already on or has no free region.
    pub fn take() -> Option<Region> {
        // SAFETY: one read of the MPU control register.
        if unsafe { (&*cortex_m::peripheral::MPU::PTR).ctrl.read() } & CTRL_ENABLE != 0 {
            return None;
        }
        // SAFETY: programs a free region over exactly the store's region.
        if !unsafe { mpu_cover(map::BASE, map::END) } {
            return None;
        }
        // SAFETY: enables the MPU, the default map kept for all else.
        unsafe { (&*cortex_m::peripheral::MPU::PTR).ctrl.write(CTRL_ENABLE | CTRL_PRIVDEFENA) };
        // SAFETY: the barriers that make the new MPU state effective.
        unsafe { asm!("dsb", "isb", options(nostack, preserves_flags)) };
        Some(Region { _private: () })
    }
}

/// Unlock the non-secure flash registers (FLASH_NSKEYR); `false` when they stay locked.
fn unlock() -> bool {
    if !FLASH.nscr().read().lock() {
        return true;
    }
    FLASH.nskeyr().write_value(FLASH_UNLOCK1);
    FLASH.nskeyr().write_value(FLASH_UNLOCK2);
    !FLASH.nscr().read().lock()
}

fn lock() {
    FLASH.nscr().modify(|w| w.set_lock(true));
}

/// Clear every error bit of NSSR (write 1 to clear).
fn clear_errors() {
    FLASH.nssr().modify(|w| w.0 |= NSSR_ERROR);
}

/// Bounded SysTick wait until the flash is no longer busy: BSY, and for a
/// program WDW too. NSSR as it stands at the end, busy or not.
fn wait_done(program: bool) -> Nssr {
    bsp_u585::ensure_systick_running();
    let t0 = bsp_u585::systick_now();
    loop {
        let sr = FLASH.nssr().read();
        if !sr.bsy() && !(program && sr.wdw()) {
            return sr;
        }
        if t0.wrapping_sub(bsp_u585::systick_now()) & 0x00FF_FFFF >= WAIT_TICKS {
            return sr;
        }
    }
}

/// NSSR without a timeout and without an error bit.
fn clean(sr: Nssr) -> bool {
    !sr.bsy() && !sr.wdw() && sr.0 & NSSR_ERROR == 0
}

/// The end of every program and erase: the bounded wait, the operation bits off, lock;
/// an error bit or a timeout is `WriteFault`.
fn finish(program: bool) -> Result<(), FlashError> {
    let sr = wait_done(program);
    FLASH.nscr().write_value(Nscr(0));
    lock();
    if clean(sr) {
        Ok(())
    } else {
        Err(FlashError::WriteFault)
    }
}

impl Flash for Region {
    fn geometry(&self) -> Geometry {
        Geometry {
            word_bytes: map::WORD_BYTES,
            page_bytes: map::PAGE_BYTES,
            page_count: map::PAGE_COUNT,
        }
    }

    /// `EccNmi` for a word outside the region, never "erased".
    fn read_word(&self, addr: usize) -> Result<[u8; 16], FlashError> {
        let target = map::word_addr(addr).ok_or(FlashError::EccNmi)?;
        Ok(map::word_bytes(self.read_guarded(target, map::companion_addr(target))?))
    }

    fn program_word(&mut self, addr: usize, word: [u8; 16]) -> Result<(), FlashError> {
        let target = map::word_addr(addr).ok_or(FlashError::WriteFault)?;
        match self.read_word(addr) {
            Ok(blank) if blank == [0xFF; 16] => {}
            // Not erased, or unreadable: nothing is written.
            _ => return Err(FlashError::NotErased),
        }
        let words = map::word_u32(word);
        gate(target, map::WORD_BYTES)?;
        let mut pg = Nscr(0);
        pg.set_pg(true);
        FLASH.nscr().write_value(pg);
        // The region is normal memory, the flash registers are device memory: the order between them is asked for.
        cortex_m::asm::dsb();
        // SAFETY: four 32-bit stores program the 128-bit word at `target`, which `gate` put inside the region.
        unsafe {
            for (i, word) in words.into_iter().enumerate() {
                core::ptr::write_volatile((target + i * 4) as *mut u32, word);
            }
        }
        cortex_m::asm::dsb();
        finish(true)
    }

    /// Page erase of the region page `page`: a page of 64 or more is `WriteFault`.
    fn erase_page(&mut self, page: usize) -> Result<(), FlashError> {
        let (Some((bank2, number)), Some(addr)) = (map::bank_page(page), map::page_addr(page)) else {
            return Err(FlashError::WriteFault);
        };
        gate(addr, map::PAGE_BYTES)?;
        let mut erase = Nscr(0);
        erase.set_per(true);
        erase.set_pnb(number);
        erase.set_bker(bank2);
        FLASH.nscr().write_value(erase);
        FLASH.nscr().modify(|w| w.set_strt(true));
        finish(false)
    }
}
