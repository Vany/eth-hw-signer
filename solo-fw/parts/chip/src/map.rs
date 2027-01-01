//! The pure geometry of the store's flash region (RM0456 chapter 7): word index
//! to address, page to bank and page number, the bounds, the ECC address and
//! RDP decoding. No dependency, so the host crate `map-test/` includes this
//! file by `#[path]`.

/// Bytes per word: the U5 programs and checks ECC 128 bits at a time.
pub const WORD_BYTES: usize = 16;
/// Bytes per page: the erase unit.
pub const PAGE_BYTES: usize = 8192;
/// Pages of the region.
pub const PAGE_COUNT: usize = 64;
/// First address of the region: bank 1 page 96.
pub const BASE: usize = 0x080C_0000;
/// One past the last address of the region: bank 2 page 32.
pub const END: usize = 0x0814_0000;
/// Words of the region.
pub const WORD_COUNT: usize = PAGE_COUNT * PAGE_BYTES / WORD_BYTES;
/// Pages per bank: 1 MB / 8 KB.
const BANK_PAGES: usize = 128;
/// Region pages in each bank.
const HALF: usize = PAGE_COUNT / 2;
/// Bank 1 starts here; bank 2 is `BANK_BYTES` above.
const BANK1_BASE: usize = 0x0800_0000;
const BANK_BYTES: usize = 1 << 20;

/// The chip's own ECC test words in system flash: one wrong bit, two wrong bits (RM0456 7.3.2).
pub const ONE_BIT_WORD: usize = 0x0BFA_1F00;
pub const TWO_BIT_WORD: usize = 0x0BFA_1F80;

/// The address of word `word`, `None` outside 0..WORD_COUNT.
pub fn word_addr(word: usize) -> Option<usize> {
    (word < WORD_COUNT).then(|| BASE + word * WORD_BYTES)
}

/// The first address of page `page`, `None` outside 0..PAGE_COUNT.
pub fn page_addr(page: usize) -> Option<usize> {
    (page < PAGE_COUNT).then(|| BASE + page * PAGE_BYTES)
}

/// `(bank 2?, page number inside the bank)` of page `page`: region pages
/// 0..=31 are bank 1 pages 96..=127, 32..=63 are bank 2 pages 0..=31.
pub fn bank_page(page: usize) -> Option<(bool, u8)> {
    match page {
        0..HALF => Some((false, (BANK_PAGES - HALF + page) as u8)),
        HALF..PAGE_COUNT => Some((true, (page - HALF) as u8)),
        _ => None,
    }
}

/// The `len` bytes from `addr` lie inside the region: the bound every program
/// and erase goes through.
pub fn in_region(addr: usize, len: usize) -> bool {
    addr >= BASE && addr.checked_add(len).is_some_and(|end| end <= END)
}

/// Whether an ARMv8-M MPU region can cover exactly `base..end`: both bounds multiples of 32, no power of two asked.
pub fn mpu_fits(base: usize, end: usize) -> bool {
    base < end && base.is_multiple_of(32) && end.is_multiple_of(32)
}

/// The companion of the word at `addr`: the word at the same offset in page XOR 1, so in the same bank, and never in
/// the same buffered line of the flash interface (RM0456 7.3.2).
pub fn companion_addr(addr: usize) -> usize {
    addr ^ PAGE_BYTES
}

/// The four 32-bit words the flash holds for `word`: the low address first,
/// each little-endian (how the BSP programs its own records).
pub fn word_u32(word: [u8; 16]) -> [u32; 4] {
    [
        u32::from_le_bytes([word[0], word[1], word[2], word[3]]),
        u32::from_le_bytes([word[4], word[5], word[6], word[7]]),
        u32::from_le_bytes([word[8], word[9], word[10], word[11]]),
        u32::from_le_bytes([word[12], word[13], word[14], word[15]]),
    ]
}

/// Back from [`word_u32`]'s four words to the 16 bytes.
pub fn word_bytes(words: [u32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let (slots, _) = out.as_chunks_mut::<4>();
    for (slot, word) in slots.iter_mut().zip(words) {
        *slot = word.to_le_bytes();
    }
    out
}

/// `0xAA` is level 0, `0xCC` level 2, everything else level 1 (RM0456, OPTR.RDP).
pub fn rdp_level(rdp: u8) -> u8 {
    match rdp {
        0xAA => 0,
        0xCC => 2,
        _ => 1,
    }
}

/// Whether FLASH_ECCR's address fields name the word at `addr` (RM0456 7.3.2): ADDR_ECC is the byte offset from the
/// start of bank BK_ECC ("ADDR_ECC[3:0] are always cleared"). SYSF_ECC = 1 names only the two system flash test
/// words, whose address the manual doesn't count.
#[inline(always)]
pub fn ecc_names(addr_ecc: u32, bank2: bool, sysf: bool, addr: usize) -> bool {
    if sysf {
        return addr == ONE_BIT_WORD || addr == TWO_BIT_WORD;
    }
    let bank = BANK1_BASE + if bank2 { BANK_BYTES } else { 0 };
    addr.checked_sub(bank) == Some(addr_ecc as usize)
}
