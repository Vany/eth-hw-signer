//! The rollback counter and the four registers that die with it, in the
//! backup domain of the STM32U585 (RM0456, TAMP): the monotonic
//! counter `TAMP_COUNT1R` and the backup registers 28, 29, 30, 31.
//!
//! embassy's init resets the backup domain when the RTC clock selection it
//! finds differs from its configuration (`embassy-stm32/src/rcc/bd.rs`):
//! every image of this board uses `bsp_u585`'s configuration, so it finds
//! what it left. An image that changes `config.rcc.ls` zeroes the counter,
//! and the signer then freezes the board.
//!
//! No tamper source is ever enabled here: a tamper event would erase the
//! registers.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

use embassy_stm32::pac::tamp::regs::Bkpr;
use embassy_stm32::pac::{PWR, RCC, TAMP};
use embassy_stm32::pac::common::{RW, Reg};
use solo_api::seams::{Anchor, Register, Retained};

/// Reads until a write of the backup domain shows, at most.
const READS: usize = 1000;

static TAKEN: AtomicBool = AtomicBool::new(false);

/// The board's rollback counter. Only [`backup`] makes one.
pub struct Counter {
    _private: (),
}

/// The four registers that live and die with the counter. Only [`backup`] makes one.
pub struct Registers {
    _private: (),
}

/// Turn on the power interface clock and the RTC/TAMP bus clock, set `DBP`
/// (read back, bounded), change nothing else in the backup domain, and give
/// the counter and the registers: once.
pub fn backup() -> Option<(Counter, Registers)> {
    if TAKEN.swap(true, Ordering::SeqCst) {
        return None;
    }
    RCC.ahb3enr().modify(|w| w.set_pwren(true));
    RCC.apb3enr().modify(|w| w.set_rtcapben(true));
    PWR.dbpcr().modify(|w| w.set_dbp(true));
    for _ in 0..READS {
        if PWR.dbpcr().read().dbp() {
            return Some((Counter { _private: () }, Registers { _private: () }));
        }
    }
    None
}

impl Anchor for Counter {
    fn read(&self) -> u32 {
        TAMP.countr().read().count()
    }

    /// One write raises the counter by one; at `u32::MAX` nothing is written.
    fn bump(&mut self) -> u32 {
        let before = self.read();
        if before == u32::MAX {
            return before;
        }
        TAMP.countr().write(|w| w.set_count(0));
        // SAFETY: the barrier that lets the write land before the reads.
        unsafe { asm!("dsb", options(nostack, preserves_flags)) };
        let mut now = before;
        for _ in 0..READS {
            now = self.read();
            if now != before {
                break;
            }
        }
        now
    }
}

/// The backup register behind `register`: 28, 29, 30, 31.
fn reg(register: Register) -> Reg<Bkpr, RW> {
    match register {
        Register::Cuts => TAMP.bkpr(28),
        Register::Next => TAMP.bkpr(29),
        Register::Last => TAMP.bkpr(30),
        Register::Segments => TAMP.bkpr(31),
    }
}

impl Retained for Registers {
    fn get(&self, register: Register) -> u32 {
        reg(register).read().bkp()
    }

    /// Writes, then reads until the value is there (at most `READS` times): the store compares with `get`.
    fn set(&mut self, register: Register, value: u32) {
        reg(register).write(|w| w.set_bkp(value));
        // SAFETY: the barrier that lets the write land before the reads.
        unsafe { asm!("dsb", options(nostack, preserves_flags)) };
        for _ in 0..READS {
            if self.get(register) == value {
                return;
            }
        }
    }
}
