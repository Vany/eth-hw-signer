//! After a reset: run, or go to the ROM's DFU loader (asked for by the host, or after a fault).

use embassy_stm32::pac::RCC;

use crate::boot_action::{boot_action, BootAction};
use crate::breadcrumb::{self, MAGIC};
use crate::flash_ops;
use crate::systick_preinit;

const BREADCRUMB_FLASH: usize = 0x081F_E000;
const BREADCRUMB_BANK2_PAGE: u8 = 127;
const BOOT_FLASH_VTOR: u32 = 0x0800_0000;

fn persist_breadcrumb() {
    // The last flash page: memory.x keeps the image below it.
    if !flash_ops::flash_unlock() {
        return;
    }
    if !flash_ops::flash_erase_page(BREADCRUMB_BANK2_PAGE) {
        return;
    }
    if !flash_ops::flash_unlock() {
        return;
    }
    let src = breadcrumb::as_bytes();
    for chunk in 0..3 {
        let base = chunk * 16;
        let mut words = [0xFFFF_FFFFu32; 4];
        for word in 0..4 {
            let off = base + word * 4;
            if off < 40 {
                let b = src[off..off + 4].try_into().unwrap();
                words[word] = u32::from_le_bytes(b);
            }
        }
        if !flash_ops::flash_program_quadword(BREADCRUMB_FLASH + base, words) {
            return;
        }
        if !flash_ops::flash_unlock() {
            return;
        }
    }
    flash_ops::flash_lock();
}

fn clear_reset_flags() {
    RCC.csr().modify(|w| w.set_rmvf(true));
}

/// First in firmware `main`: SysTick if needed, then DFU path, VTOR fix, else Run.
pub fn boot_gate() {
    systick_preinit::ensure_systick_running();
    let valid = breadcrumb::with(|bc| bc.magic == MAGIC);
    breadcrumb::init_if_invalid();
    let iwdg_rst = RCC.csr().read().iwdgrstf();
    let (go_dfu, persisted) = breadcrumb::with(|bc| (bc.go_dfu, bc.persisted != 0));
    let action = boot_action(valid, go_dfu, iwdg_rst, persisted);
    if action != BootAction::Run {
        breadcrumb::with(|bc| {
            if action == BootAction::PersistThenDfu {
                bc.persisted = 1;
            }
            bc.go_dfu = 0;
        });
        if action == BootAction::PersistThenDfu {
            persist_breadcrumb();
        }
    }
    // On every way on: IWDGRSTF is sticky, and left set it would make a later reset look like the watchdog's.
    clear_reset_flags();
    if action != BootAction::Run {
        crate::enter_system_dfu();
    }
    // A run starts clean, so the next fault is saved again.
    breadcrumb::with(|bc| bc.persisted = 0);
    maybe_fixup_vtor_after_rom();
}

fn maybe_fixup_vtor_after_rom() {
    let vtor = unsafe { (*cortex_m::peripheral::SCB::PTR).vtor.read() };
    if vtor == BOOT_FLASH_VTOR {
        breadcrumb::with(|bc| bc.vtor_fixup = 0);
        return;
    }
    let needs = breadcrumb::with(|bc| bc.vtor_fixup == 0);
    if !needs {
        return;
    }
    breadcrumb::with(|bc| {
        bc.stage = 1;
        bc.vtor_fixup = 1;
        bc.boots = bc.boots.saturating_add(1);
    });
    cortex_m::peripheral::SCB::sys_reset();
}