//! Internal flash primitives: unlock/erase/program.

use embassy_stm32::pac::flash::regs::{Nscr, Nssr};
use embassy_stm32::pac::FLASH;

use crate::flash_pure::NSSR_ERROR_CLEAR_MASK;
use crate::systick_preinit;

const FLASH_UNLOCK1: u32 = 0x4567_0123;
const FLASH_UNLOCK2: u32 = 0xCDEF_89AB;
const WAIT_TICKS: u32 = 8_000_000;

fn tick_elapsed(t0: u32) -> u32 {
    let now = systick_preinit::systick_now();
    t0.wrapping_sub(now) & 0x00FF_FFFF
}

fn nssr_has_error(sr: Nssr) -> bool {
    sr.operr()
        || sr.progerr()
        || sr.wrperr()
        || sr.pgaerr()
        || sr.sizerr()
        || sr.pgserr()
        || sr.optwerr()
}

/// Bounded SysTick wait: flash reports busy in NSSR.BSY until the command finishes.
fn wait_bsy_clear() -> Nssr {
    systick_preinit::ensure_systick_running();
    let t0 = systick_preinit::systick_now();
    while FLASH.nssr().read().bsy() {
        if tick_elapsed(t0) >= WAIT_TICKS {
            break;
        }
    }
    FLASH.nssr().read()
}

/// Bounded wait for program: BSY and WDW must clear (NSSR WDW = wait-for-write).
fn wait_program_done() -> Nssr {
    systick_preinit::ensure_systick_running();
    let t0 = systick_preinit::systick_now();
    loop {
        let sr = FLASH.nssr().read();
        if !sr.bsy() && !sr.wdw() {
            return sr;
        }
        if tick_elapsed(t0) >= WAIT_TICKS {
            return sr;
        }
    }
}

pub fn flash_clear_errors() {
    FLASH.nssr().modify(|w| w.0 |= NSSR_ERROR_CLEAR_MASK);
}

pub fn flash_unlock() -> bool {
    if !FLASH.nscr().read().lock() {
        return true;
    }
    FLASH.nskeyr().write_value(FLASH_UNLOCK1);
    FLASH.nskeyr().write_value(FLASH_UNLOCK2);
    !FLASH.nscr().read().lock()
}

pub fn flash_lock() {
    FLASH.nscr().modify(|w| w.set_lock(true));
}

pub fn flash_erase_page(bank2_page: u8) -> bool {
    flash_clear_errors();
    let mut erase = Nscr(0);
    erase.set_per(true);
    erase.set_pnb(bank2_page);
    erase.set_bker(true);
    FLASH.nscr().write_value(erase);
    FLASH.nscr().modify(|w| w.set_strt(true));
    let sr = wait_bsy_clear();
    let ok = !sr.bsy() && !nssr_has_error(sr);
    FLASH.nscr().write_value(Nscr(0));
    flash_lock();
    ok
}

pub fn flash_program_quadword(addr: usize, words: [u32; 4]) -> bool {
    use crate::flash_pure::quadword_addr_ok;
    if !quadword_addr_ok(addr) {
        flash_lock();
        return false;
    }
    flash_clear_errors();
    let mut pg = Nscr(0);
    pg.set_pg(true);
    FLASH.nscr().write_value(pg);
    for (i, &w) in words.iter().enumerate() {
        unsafe {
            core::ptr::write_volatile((addr + i * 4) as *mut u32, w);
        }
    }
    let sr = wait_program_done();
    let ok = !sr.bsy() && !sr.wdw() && !nssr_has_error(sr);
    FLASH.nscr().write_value(Nscr(0));
    flash_lock();
    ok
}