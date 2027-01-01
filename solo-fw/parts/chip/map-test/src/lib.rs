//! Host tests for the pure map of `parts/chip`: word index to address, page to
//! bank and page number, the bounds, the companion, ECC naming, RDP decoding.
//! Expected values are literals from the geometry the store uses: words of
//! 16 bytes, pages of 8192 bytes, 64 pages, region 0x080C_0000..0x0814_0000,
//! region page 0..=31 = bank 1 page 96..=127, 32..=63 = bank 2 page 0..=31.
// The crate exists for its tests: outside them nothing uses the map.
#![allow(dead_code)]
#[path = "../../src/map.rs"]
mod map;

/// `(region page, first address, bank page)`: the first address and, inside
/// the region, `(bank 2?, page number in the bank)`.
type Row = (usize, Option<usize>, Option<(bool, u8)>);

/// Region pages 0..=33.
const PAGES_0_33: [Row; 34] = [
    (0, Some(0x080C_0000), Some((false, 96))),
    (1, Some(0x080C_2000), Some((false, 97))),
    (2, Some(0x080C_4000), Some((false, 98))),
    (3, Some(0x080C_6000), Some((false, 99))),
    (4, Some(0x080C_8000), Some((false, 100))),
    (5, Some(0x080C_A000), Some((false, 101))),
    (6, Some(0x080C_C000), Some((false, 102))),
    (7, Some(0x080C_E000), Some((false, 103))),
    (8, Some(0x080D_0000), Some((false, 104))),
    (9, Some(0x080D_2000), Some((false, 105))),
    (10, Some(0x080D_4000), Some((false, 106))),
    (11, Some(0x080D_6000), Some((false, 107))),
    (12, Some(0x080D_8000), Some((false, 108))),
    (13, Some(0x080D_A000), Some((false, 109))),
    (14, Some(0x080D_C000), Some((false, 110))),
    (15, Some(0x080D_E000), Some((false, 111))),
    (16, Some(0x080E_0000), Some((false, 112))),
    (17, Some(0x080E_2000), Some((false, 113))),
    (18, Some(0x080E_4000), Some((false, 114))),
    (19, Some(0x080E_6000), Some((false, 115))),
    (20, Some(0x080E_8000), Some((false, 116))),
    (21, Some(0x080E_A000), Some((false, 117))),
    (22, Some(0x080E_C000), Some((false, 118))),
    (23, Some(0x080E_E000), Some((false, 119))),
    (24, Some(0x080F_0000), Some((false, 120))),
    (25, Some(0x080F_2000), Some((false, 121))),
    (26, Some(0x080F_4000), Some((false, 122))),
    (27, Some(0x080F_6000), Some((false, 123))),
    (28, Some(0x080F_8000), Some((false, 124))),
    (29, Some(0x080F_A000), Some((false, 125))),
    (30, Some(0x080F_C000), Some((false, 126))),
    (31, Some(0x080F_E000), Some((false, 127))),
    (32, Some(0x0810_0000), Some((true, 0))),
    (33, Some(0x0810_2000), Some((true, 1))),
];

/// Region pages 34..=65; 64 and 65 are outside.
const PAGES_34_65: [Row; 32] = [
    (34, Some(0x0810_4000), Some((true, 2))),
    (35, Some(0x0810_6000), Some((true, 3))),
    (36, Some(0x0810_8000), Some((true, 4))),
    (37, Some(0x0810_A000), Some((true, 5))),
    (38, Some(0x0810_C000), Some((true, 6))),
    (39, Some(0x0810_E000), Some((true, 7))),
    (40, Some(0x0811_0000), Some((true, 8))),
    (41, Some(0x0811_2000), Some((true, 9))),
    (42, Some(0x0811_4000), Some((true, 10))),
    (43, Some(0x0811_6000), Some((true, 11))),
    (44, Some(0x0811_8000), Some((true, 12))),
    (45, Some(0x0811_A000), Some((true, 13))),
    (46, Some(0x0811_C000), Some((true, 14))),
    (47, Some(0x0811_E000), Some((true, 15))),
    (48, Some(0x0812_0000), Some((true, 16))),
    (49, Some(0x0812_2000), Some((true, 17))),
    (50, Some(0x0812_4000), Some((true, 18))),
    (51, Some(0x0812_6000), Some((true, 19))),
    (52, Some(0x0812_8000), Some((true, 20))),
    (53, Some(0x0812_A000), Some((true, 21))),
    (54, Some(0x0812_C000), Some((true, 22))),
    (55, Some(0x0812_E000), Some((true, 23))),
    (56, Some(0x0813_0000), Some((true, 24))),
    (57, Some(0x0813_2000), Some((true, 25))),
    (58, Some(0x0813_4000), Some((true, 26))),
    (59, Some(0x0813_6000), Some((true, 27))),
    (60, Some(0x0813_8000), Some((true, 28))),
    (61, Some(0x0813_A000), Some((true, 29))),
    (62, Some(0x0813_C000), Some((true, 30))),
    (63, Some(0x0813_E000), Some((true, 31))),
    (64, None, None),
    (65, None, None),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geometry_is_16_byte_words_in_8k_pages() {
        assert_eq!((map::WORD_BYTES, map::PAGE_BYTES, map::PAGE_COUNT), (16, 8192, 64));
        assert_eq!(map::WORD_COUNT, 32_768);
        assert_eq!((map::BASE, map::END), (0x080C_0000, 0x0814_0000));
    }

    #[test]
    fn every_page_0_to_65_has_its_address_bank_and_number() {
        for (page, address, bank) in PAGES_0_33.into_iter().chain(PAGES_34_65) {
            assert_eq!(map::page_addr(page), address, "address of page {page}");
            assert_eq!(map::bank_page(page), bank, "bank page of {page}");
        }
    }

    #[test]
    fn words_first_last_page_edges_outside_and_max() {
        assert_eq!(map::word_addr(0), Some(0x080C_0000));
        assert_eq!(map::word_addr(511), Some(0x080C_1FF0));
        assert_eq!(map::word_addr(512), Some(0x080C_2000));
        assert_eq!(map::word_addr(16_383), Some(0x080F_FFF0));
        assert_eq!(map::word_addr(16_384), Some(0x0810_0000));
        assert_eq!(map::word_addr(32_767), Some(0x0813_FFF0));
        assert_eq!(map::word_addr(32_768), None);
        assert_eq!(map::word_addr(usize::MAX), None);
    }

    #[test]
    fn words_fill_the_pages_and_the_pages_fill_the_region() {
        for page in 0..64 {
            let first = map::word_addr(page * 512);
            let last = map::word_addr(page * 512 + 511);
            assert_eq!((first, last), (map::page_addr(page), map::page_addr(page).map(|a| a + 0x1FF0)));
        }
        assert_eq!(map::page_addr(63).map(|a| a + 8192), Some(map::END));
    }

    #[test]
    fn bounds_take_the_whole_region_and_nothing_outside() {
        assert!(map::in_region(0x080C_0000, 16));
        assert!(map::in_region(0x0813_FFF0, 16));
        assert!(map::in_region(0x080C_0000, 0x8_0000));
        assert!(!map::in_region(0x080B_FFF0, 16));
        assert!(!map::in_region(0x0814_0000, 16));
        assert!(!map::in_region(0x0813_FFF0, 8192));
        assert!(!map::in_region(0x080B_F000, 0x8_0000));
        assert!(!map::in_region(usize::MAX, 16));
        assert!(!map::in_region(0x080C_0000, usize::MAX));
    }

    #[test]
    fn companion_is_the_same_offset_in_page_xor_1() {
        assert_eq!(map::companion_addr(0x080C_0000), 0x080C_2000);
        assert_eq!(map::companion_addr(0x080C_2010), 0x080C_0010);
        assert_eq!(map::companion_addr(0x080C_1FF0), 0x080C_3FF0);
        assert_eq!(map::companion_addr(0x080F_FFE0), 0x080F_DFE0);
        assert_eq!(map::companion_addr(0x0810_0000), 0x0810_2000);
        assert_eq!(map::companion_addr(0x0813_FFF0), 0x0813_DFF0);
    }

    #[test]
    fn ecc_address_is_the_byte_offset_in_the_bank() {
        // Word 0: bank 1, 0x080C_0000 - 0x0800_0000.
        assert!(map::ecc_names(0xC_0000, false, false, 0x080C_0000));
        assert!(!map::ecc_names(0xC_0000, false, false, 0x080C_0010));
        assert!(!map::ecc_names(0xC_0000, true, false, 0x080C_0000));
        assert!(!map::ecc_names(0xC000, false, false, 0x080C_0000));
        assert!(map::ecc_names(0xF_FFF0, false, false, 0x080F_FFF0));
        // Bank 2 counts from its own start; its last word of the region.
        assert!(map::ecc_names(0, true, false, 0x0810_0000));
        assert!(map::ecc_names(0x3_FFF0, true, false, 0x0813_FFF0));
        assert!(!map::ecc_names(0x3_FFF0, false, false, 0x0813_FFF0));
        assert!(!map::ecc_names(0, true, false, 0x080C_0000));
        // The system flash test words: SYSF_ECC alone names them.
        assert!(map::ecc_names(0x1F8, true, true, 0x0BFA_1F80));
        assert!(map::ecc_names(0xFFFFF, false, true, 0x0BFA_1F00));
        assert!(!map::ecc_names(0xFFFFF, true, false, 0x0813_FFF0));
        // An error there is never a store word's.
        assert!(!map::ecc_names(0xC_0000, false, true, 0x080C_0000));
    }

    #[test]
    fn an_mpu_region_covers_the_store() {
        assert!(map::mpu_fits(0x080C_0000, 0x0814_0000));
        assert!(map::mpu_fits(0x0BFA_1F00, 0x0BFA_2000));
        for (base, end) in [(0x080C_0010, 0x0814_0000), (0x080C_0000, 0x0814_0010), (0x080C_0000, 0x080C_0000), (0x0814_0000, 0x080C_0000)] {
            assert!(!map::mpu_fits(base, end));
        }
    }

    #[test]
    fn rdp_decodes_three_levels() {
        assert_eq!(map::rdp_level(0xAA), 0);
        assert_eq!(map::rdp_level(0xCC), 2);
        assert_eq!(map::rdp_level(0x55), 1);
        assert_eq!(map::rdp_level(0x00), 1);
        assert_eq!(map::rdp_level(0xFF), 1);
    }

    #[test]
    fn word_bytes_are_four_little_endian_u32_low_address_first() {
        let bytes: [u8; 16] = core::array::from_fn(|i| i as u8);
        assert_eq!(map::word_u32(bytes), [0x0302_0100, 0x0706_0504, 0x0B0A_0908, 0x0F0E_0D0C]);
        assert_eq!(map::word_bytes([0x0302_0100, 0x0706_0504, 0x0B0A_0908, 0x0F0E_0D0C]), bytes);
        assert_eq!(map::word_u32(map::word_bytes([0x534F_4C4F; 4])), [0x534F_4C4F; 4]);
        assert_eq!(map::word_bytes([u32::MAX; 4]), [0xFF; 16]);
    }
}
