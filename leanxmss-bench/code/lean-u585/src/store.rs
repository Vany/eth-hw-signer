//! The board as lean-core's `Platform` and `Device`: records appended to the bank-2 scratch pages, ERASE, and the
//! INFO lines. Every flash write of this image goes through `bsp_u585`'s `flash_ops` and through [`scratch_addr`],
//! the one place a page and an address are checked against the scratch range.
use core::fmt::Write;

use bsp_u585::{flash_erase_page, flash_program_quadword, flash_unlock};
use embassy_stm32::adc::Adc;
use embassy_stm32::peripherals::ADC4;
use lean_core::proto::Device;
use lean_core::{Platform, RECORD_LEN};

use crate::cache_common::{self, icache_invalidate};
use crate::sysclk_measure::measure_sysclk;
use crate::temp_sample::{sample_temp, write_temp_line};

/// RM0456: bank 2 starts at 0x0810_0000, 128 pages of 8 KB. The scratch range is pages 32..=63 = 0x0814_0000..0x0818_0000.
const BANK2: usize = 0x0810_0000;
const PAGE_BYTES: usize = 8 * 1024;
const FIRST_PAGE: u8 = 32;
const LAST_PAGE: u8 = 63;
const BASE: usize = BANK2 + FIRST_PAGE as usize * PAGE_BYTES;
const END: usize = BANK2 + (LAST_PAGE as usize + 1) * PAGE_BYTES;
const PAGES: u16 = (LAST_PAGE - FIRST_PAGE) as u16 + 1;
/// Whole records the range holds; a record is not page-aligned, so the last 448 bytes stay erased.
const SLOTS: usize = (END - BASE) / RECORD_LEN;
const QUADS: usize = RECORD_LEN / 16;
const _: () = assert!(BASE == 0x0814_0000 && END == 0x0818_0000 && QUADS == 29);

/// The one place a flash address is made and checked: `page` must be a scratch page and `offset..offset+len`
/// (from the start of the range) a span that starts in it and ends inside the range. `None`: outside.
fn scratch_addr(page: u8, offset: usize, len: usize) -> Option<usize> {
    if !(FIRST_PAGE..=LAST_PAGE).contains(&page) {
        return None;
    }
    let page_start = (page - FIRST_PAGE) as usize * PAGE_BYTES;
    let end = offset.checked_add(len)?;
    if offset < page_start || offset - page_start >= PAGE_BYTES || end > END - BASE {
        return None;
    }
    Some(BASE + offset)
}

fn word_at(addr: usize) -> u32 {
    // SAFETY: a mapped internal flash word, read once per call.
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

fn slot_blank(slot: usize) -> bool {
    let addr = BASE + slot * RECORD_LEN;
    (0..RECORD_LEN / 4).all(|i| word_at(addr + 4 * i) == u32::MAX)
}

/// The first record slot from which the rest of the range reads all 0xFF, found from the end so that a torn record
/// counts as written and is never programmed again. Only a commit reads the scratch pages, never boot or INFO:
/// a word torn by a power cut can fault on read, and that must not keep the board from reaching ERASE.
fn first_blank_slot() -> usize {
    let mut slot = SLOTS;
    while slot > 0 && slot_blank(slot - 1) {
        slot -= 1;
    }
    slot
}

/// The state after a start: nothing scanned, so the first commit looks for the append position.
pub struct Store {
    adc: Adc<'static, ADC4>,
    /// The SYSCLK the HAL configured (nominal); INFO measures it.
    sysclk_hz: u32,
    hse_hz: u32,
    idcode: (u32, u32),
    /// The record slot the next commit goes to; `None` until the first commit after a start, or when ERASE failed.
    pos: Option<usize>,
}

impl Store {
    pub fn new(adc: Adc<'static, ADC4>, sysclk_hz: u32, hse_hz: u32, idcode: (u32, u32)) -> Self {
        Self { adc, sysclk_hz, hse_hz, idcode, pos: None }
    }
}

impl Platform for Store {
    fn cycles(&self) -> u32 {
        cortex_m::peripheral::DWT::cycle_count()
    }

    fn commit(&mut self, record: &[u8; RECORD_LEN]) -> Option<[u8; RECORD_LEN]> {
        let slot = match self.pos {
            Some(slot) => slot,
            None => {
                // The append position is found at the first commit after a start, never at boot.
                icache_invalidate();
                let slot = first_blank_slot();
                self.pos = Some(slot);
                slot
            }
        };
        if slot >= SLOTS {
            return None; // the range is full
        }
        // A quad-word that failed has left words behind too: the slot is used up either way.
        self.pos = Some(slot + 1);
        let offset = slot * RECORD_LEN;
        let addr = scratch_addr(FIRST_PAGE + (offset / PAGE_BYTES) as u8, offset, RECORD_LEN)?;
        for q in 0..QUADS {
            let mut words = [0u32; 4];
            for (w, dst) in words.iter_mut().enumerate() {
                let at = 16 * q + 4 * w;
                *dst = u32::from_le_bytes(record[at..at + 4].try_into().ok()?);
            }
            // flash_ops locks the flash after every program: unlock before each quad-word.
            if !flash_unlock() || !flash_program_quadword(addr + 16 * q, words) {
                return None;
            }
        }
        // ICACHE caches flash data reads: without this the read-back can show old bytes.
        icache_invalidate();
        let mut back = [0u8; RECORD_LEN];
        for i in 0..RECORD_LEN / 4 {
            back[4 * i..4 * i + 4].copy_from_slice(&word_at(addr + 4 * i).to_le_bytes());
        }
        Some(back)
    }
}

impl Device for Store {
    fn info(&mut self, next_leaf: u32, out: &mut dyn Write) {
        let _ = writeln!(out, "next_leaf={next_leaf}");
        match self.pos {
            Some(slot) => {
                let _ = writeln!(out, "append_pos={slot}");
            }
            None => {
                let _ = writeln!(out, "append_pos=not scanned");
            }
        }
        let _ = writeln!(
            out,
            "scratch=0x{BASE:08x}..0x{END:08x} pages={FIRST_PAGE}..={LAST_PAGE} slots={SLOTS} record_bytes={RECORD_LEN}"
        );
        let _ = writeln!(out, "serial={}", bsp_u585::usb_serial());
        let _ = writeln!(out, "usb=product:{} vid_pid=1209:0001", bsp_u585::usb_product());
        let _ = writeln!(out, "IDCODE dev=0x{:03x} rev=0x{:04x}", self.idcode.0, self.idcode.1);
        let _ = writeln!(out, "build={}", env!("BUILD_ID"));
        let _ = writeln!(out, "hash={}", lean_core::HASH_IMPL);
        // About 10 ms with the interrupts masked: a missed capture panics, and a panic ends in ROM DFU.
        let measured = cortex_m::interrupt::free(|_| measure_sysclk(self.sysclk_hz, self.hse_hz));
        let _ = writeln!(
            out,
            "SYSCLK hz={} src={} nominal={} hse_ref={} method=dwt-vs-hse32",
            measured.hz, measured.src, measured.nominal_hz, measured.hse_ref_hz
        );
        let (cr, sr) = cache_common::read_icache_regs();
        let _ = writeln!(out, "ICACHE_CR=0x{cr:08x} ICACHE_SR=0x{sr:08x}");
        let _ = writeln!(out, "FLASH_ACR=0x{:08x}", cache_common::read_acr());
        write_temp_line(out, "info", sample_temp(&mut self.adc));
        let _ = writeln!(out, "pins=usb_dm=PA11 usb_dp=PA12 vbus_sense=none");
        let _ = writeln!(out, "key=test key, seed compiled in");
    }

    fn erase(&mut self) -> Option<(u32, u16)> {
        let t0 = self.cycles();
        for page in FIRST_PAGE..=LAST_PAGE {
            let offset = (page - FIRST_PAGE) as usize * PAGE_BYTES;
            let erased = scratch_addr(page, offset, PAGE_BYTES).is_some()
                && flash_unlock()
                && flash_erase_page(page);
            if !erased {
                self.pos = None; // not erased (whole): the next commit scans again
                return None;
            }
            // Kicked per page: the ~4 s watchdog cannot bite mid-ERASE and leave the range half erased.
            bsp_u585::iwdg_task::iwdg_refresh();
        }
        icache_invalidate();
        self.pos = Some(0);
        Some((self.cycles().wrapping_sub(t0), PAGES))
    }

    fn millis(&self) -> u32 {
        embassy_time::Instant::now().as_millis() as u32
    }
}
