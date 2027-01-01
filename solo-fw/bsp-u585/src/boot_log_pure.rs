//! Pure boot-log slot search and record layout.

#![allow(dead_code)] // free-slot helper is host-tested via #[path]; device scans flash.

pub const BOOT_LOG_MAGIC: u32 = 0x4C4F_4731;
pub const BOOT_LOG_PAGE_SLOTS: usize = 512;

pub fn boot_log_record(slot: u32, stage: u32, data: u32) -> [u32; 4] {
    [BOOT_LOG_MAGIC, slot, stage, data]
}

fn quadword_all_ff(words: &[u32; 4]) -> bool {
    words.iter().all(|&w| w == 0xFFFF_FFFF)
}

/// First all-0xFFFF_FFFF quad-word in slot order; None if full.
pub fn boot_log_free_slot(read: impl Fn(usize) -> [u32; 4]) -> Option<u32> {
    for slot in 0..BOOT_LOG_PAGE_SLOTS {
        if quadword_all_ff(&read(slot)) {
            return Some(slot as u32);
        }
    }
    None
}