//! Best-effort flash boot log on bank-2 page 126.

use crate::boot_log_pure::{boot_log_free_slot, boot_log_record};
use crate::flash_ops;

const BOOT_LOG_PAGE: usize = 0x081F_C000;
const BOOT_LOG_BANK2_PAGE: u8 = 126;

fn quadword_at_flash(addr: usize) -> [u32; 4] {
    let mut words = [0u32; 4];
    for (i, w) in words.iter_mut().enumerate() {
        // SAFETY: mapped internal flash read.
        *w = unsafe { core::ptr::read_volatile((addr + i * 4) as *const u32) };
    }
    words
}

/// Append one record; erases the page when full. Failures are ignored.
pub fn boot_log(stage: u32, data: u32) {
    let slot = match boot_log_free_slot(|slot| quadword_at_flash(BOOT_LOG_PAGE + slot * 16)) {
        Some(s) => s,
        None => {
            if !flash_ops::flash_unlock() {
                return;
            }
            if !flash_ops::flash_erase_page(BOOT_LOG_BANK2_PAGE) {
                return;
            }
            if !flash_ops::flash_unlock() {
                return;
            }
            0
        }
    };
    if !flash_ops::flash_unlock() {
        return;
    }
    let words = boot_log_record(slot, stage, data);
    let addr = BOOT_LOG_PAGE + (slot as usize) * 16;
    let _ = flash_ops::flash_program_quadword(addr, words);
}