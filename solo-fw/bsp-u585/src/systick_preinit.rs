//! SysTick for pre-init bounded waits. cortex-m SYST: CLKSOURCE=1, 24-bit down counter.

const SYST_CSR: *mut u32 = 0xE000_E010 as *mut u32;
const SYST_RVR: *mut u32 = 0xE000_E014 as *mut u32;
const SYST_CVR: *mut u32 = 0xE000_E018 as *mut u32;

pub fn systick_is_running() -> bool {
    unsafe { core::ptr::read_volatile(SYST_CSR) & 0x0000_0001 != 0 }
}

/// Processor-clock SysTick, reload `0xFF_FFFF`, countdown (cortex-m SYST_RVR/CVR).
pub fn start_systick() {
    unsafe {
        core::ptr::write_volatile(SYST_RVR, 0x00FF_FFFF);
        core::ptr::write_volatile(SYST_CVR, 0);
        core::ptr::write_volatile(SYST_CSR, 0x0000_0005);
    }
}

pub fn ensure_systick_running() {
    if !systick_is_running() {
        start_systick();
    }
}

pub fn systick_now() -> u32 {
    unsafe { core::ptr::read_volatile(SYST_CVR) }
}

/// SysTick countdown elapsed with 24-bit wrap (`(start - now) & 0xFF_FFFF`).
pub fn systick_elapsed(start: u32, now: u32) -> u32 {
    start.wrapping_sub(now) & 0x00FF_FFFF
}

pub fn zero_counter() {
    unsafe { core::ptr::write_volatile(SYST_CVR, 0) };
}

/// Restore SYST_CSR, RVR, CVR to 0 once before embassy init.
pub fn stop_systick() {
    unsafe {
        core::ptr::write_volatile(SYST_CSR, 0);
        core::ptr::write_volatile(SYST_RVR, 0);
        core::ptr::write_volatile(SYST_CVR, 0);
    }
}