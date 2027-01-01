//! Uptime: embassy's timer, which runs from the PLL and so from the crystal.
//! [`Uptime::start`] refuses unless the crystal is the running source, and
//! then turns on the clock security system: if the crystal fails, the chip
//! raises an NMI and `region`'s handler resets the board, which doesn't come
//! up without its crystal. So uptime never runs from an RC oscillator.

use embassy_stm32::pac::rcc::vals::{Pllsrc, Sw};
use embassy_stm32::pac::RCC;
use solo_api::seams::Tick;

/// Uptime since the board started, from the crystal.
pub struct Uptime {
    _private: (),
}

impl Uptime {
    /// `None` unless HSE is ready, is the source of PLL1, and PLL1 is SYSCLK
    /// (RM0456: RCC_CR, PLL1CFGR, CFGR1); else the clock security system goes on (`CSSON`).
    pub fn start() -> Option<Uptime> {
        if !RCC.cr().read().hserdy()
            || RCC.pll1cfgr().read().pllsrc() != Pllsrc::HSE
            || RCC.cfgr1().read().sws() != Sw::PLL1_R
        {
            return None;
        }
        RCC.cr().modify(|w| w.set_csson(true));
        Some(Uptime { _private: () })
    }
}

impl Tick for Uptime {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}
