//! The instruction cache and the flash prefetch.

use embassy_stm32::pac::icache::vals::Waysel;
use embassy_stm32::pac::{FLASH, ICACHE};

const SPIN_TIMEOUT: u32 = 10_000_000;

fn wait_inv_done() {
    for _ in 0..SPIN_TIMEOUT {
        let sr = ICACHE.sr().read();
        if !sr.busyf() && sr.bsyendf() {
            ICACHE.fcr().write(|w| w.set_cbsyendf(true));
            return;
        }
    }
    panic!("ICACHE invalidate timeout");
}

/// Empties the cache while it runs. Not right after `EN = 0`: see [`disable_icache`].
pub fn icache_invalidate() {
    // A BSYENDF left by the reset or by `disable_icache` must not count as the end of this one.
    ICACHE.fcr().write(|w| w.set_cbsyendf(true));
    ICACHE.cr().modify(|w| w.set_cacheinv(true));
    wait_inv_done();
}

/// Turns the cache off and waits until it is empty. Clearing EN starts an invalidation by itself (RM0456 8.4.5), so
/// none is started here, as in ST's driver. With a CACHEINV on top of it `wait_inv_done` timed out on the board; that
/// the two overlapped is the likely cause, not a proven one.
fn disable_icache() {
    ICACHE.cr().modify(|w| w.set_en(false));
    for _ in 0..SPIN_TIMEOUT {
        if !ICACHE.cr().read().en() && !ICACHE.sr().read().busyf() {
            return;
        }
    }
    panic!("ICACHE still busy after EN = 0");
}

/// The cache off (which empties it), 2-way, on again.
pub fn icache_on() {
    disable_icache();
    ICACHE.cr().modify(|w| w.set_waysel(Waysel::NWAY_SET_ASSOCIATIVE));
    ICACHE.cr().modify(|w| {
        w.set_hitmen(true);
        w.set_missmen(true);
        w.set_en(true);
    });
}

pub fn set_prften(on: bool) {
    let lat = FLASH.acr().read().latency();
    FLASH.acr().modify(|w| {
        w.set_latency(lat);
        w.set_prften(on);
    });
}

pub fn read_icache_regs() -> (u32, u32) {
    (ICACHE.cr().read().0, ICACHE.sr().read().0)
}

pub fn read_acr() -> u32 {
    FLASH.acr().read().0
}
