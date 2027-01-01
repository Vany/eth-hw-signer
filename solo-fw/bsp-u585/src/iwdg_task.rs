//! Independent watchdog (~4 s): LSI nominal 32 kHz per RM0456, PR div64, RLR=1999.

use embassy_stm32::pac::iwdg::vals::{Key, Pr};
use embassy_stm32::pac::IWDG;

use crate::systick_preinit::{systick_elapsed, systick_now};

const IWDG_TICKS: u32 = 1_600_000;

/// RM0456 LSI typical frequency (Hz).
pub const LSI_NOMINAL_HZ: u32 = 32_000;
pub const IWDG_DIV: u32 = 64;
pub const IWDG_RLR: u32 = 1999;

/// Approximate IWDG timeout in ms: `(RLR+1)×div/LSI`.
pub const fn iwdg_timeout_ms() -> u32 {
    (IWDG_RLR + 1) * IWDG_DIV * 1000 / LSI_NOMINAL_HZ
}

pub fn start_iwdg_before_measure() {
    IWDG.kr().write(|w| w.set_key(Key::START));
    IWDG.kr().write(|w| w.set_key(Key::ENABLE));
    IWDG.pr().write(|w| w.set_pr(Pr::DIVIDE_BY64));
    IWDG.rlr().write(|w| w.set_rl(IWDG_RLR as u16));
    let sr_t0 = systick_now();
    while IWDG.sr().read().pvu() || IWDG.sr().read().rvu() {
        if systick_elapsed(sr_t0, systick_now()) >= IWDG_TICKS {
            break;
        }
    }
    IWDG.kr().write(|w| w.set_key(Key::RESET));
}

pub fn iwdg_refresh() {
    IWDG.kr().write(|w| w.set_key(Key::RESET));
}

#[embassy_executor::task]
pub async fn iwdg_kick() {
    use embassy_time::{Duration, Timer};
    loop {
        Timer::after(Duration::from_millis(500)).await;
        iwdg_refresh();
    }
}