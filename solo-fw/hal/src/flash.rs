//! Persistent storage seam, word/page: the driver reads one
//! 128-bit word, programs one 128-bit word into ERASED flash, erases a page.
//! Record encoding, the integrity check and the pick of the latest intact
//! record belong to the store (`parts/store`), and so does the log over these
//! pages. This trait only moves bytes: no type of the store appears
//! here.

/// Flash geometry: the 128-bit word is the programming unit, the
/// page is the erase unit (a page is erased only when full, pages alternate
/// — the store's job). A page always holds a whole number of words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// Bytes per word. The programming unit is 128 bits: always 16.
    pub word_bytes: usize,
    /// Bytes per page.
    pub page_bytes: usize,
    /// Number of pages.
    pub page_count: usize,
}

impl Geometry {
    /// Words per page (`page_bytes / word_bytes`).
    pub fn words_per_page(&self) -> usize {
        debug_assert!(self.word_bytes > 0 && self.page_bytes % self.word_bytes == 0);
        self.page_bytes / self.word_bytes
    }
}

/// HAL-level flash errors. Distinct from the store's errors on
/// purpose: this enum is the driver's own vocabulary; the store maps it to
/// its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlashError {
    /// The word being programmed is not erased: a programming error (a
    /// caller bug or a broken cursor), never a silent skip.
    NotErased,
    /// Power went away during the operation (the fuse model in hal-mem).
    PowerLoss,
    /// A write failed with power on (hal-mem's write-fault model).
    WriteFault,
    /// The read raised an uncorrectable ECC error (an NMI on read). A
    /// READ fault: the caller refuses on it, never reads the location as
    /// erased.
    EccNmi,
}

/// Word/page flash. `addr` is a WORD index (byte address / 16);
/// `page` is a page index. Programming a word that is not erased is an
/// error; a torn program is the flash model's business (hal-mem leaves
/// arbitrary bytes and returns `PowerLoss`).
pub trait Flash {
    fn geometry(&self) -> Geometry;
    /// Read one 128-bit word at word index `addr`.
    fn read_word(&self, addr: usize) -> Result<[u8; 16], FlashError>;
    /// Program one 128-bit word at word index `addr` (erased only).
    fn program_word(&mut self, addr: usize, word: [u8; 16]) -> Result<(), FlashError>;
    /// Erase the whole page `page` (every word becomes erased, 0xFF).
    fn erase_page(&mut self, page: usize) -> Result<(), FlashError>;
    /// Program the words of ONE record at consecutive word addresses
    /// starting at `addr`. One call = one record append = one write for
    /// the fault models (one record append counts as one fuse
    /// write); a power loss can cut it, leaving a torn record the reader
    /// skips. The default just programs the words one by one: real
    /// hardware needs nothing more (the fault models live in hal-mem).
    fn program_record(&mut self, addr: usize, words: &[[u8; 16]]) -> Result<(), FlashError> {
        for (i, w) in words.iter().enumerate() {
            self.program_word(addr + i, *w)?;
        }
        Ok(())
    }
    /// A power transition just happened (on or off): reset transient
    /// write-fault state. The fuse (hal-mem) disarms here; real flash has
    /// nothing to do.
    fn power_stable(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tiniest word/page flash: 2 pages of 4 words, 0xFF erased.
    /// (no_std: a fixed array, no alloc.)
    struct Tiny {
        words: [[u8; 16]; 8],
    }

    impl Tiny {
        fn new() -> Self {
            Tiny { words: [[0xFF; 16]; 8] }
        }
    }

    impl Flash for Tiny {
        fn geometry(&self) -> Geometry {
            Geometry { word_bytes: 16, page_bytes: 4 * 16, page_count: 2 }
        }
        fn read_word(&self, addr: usize) -> Result<[u8; 16], FlashError> {
            Ok(self.words[addr])
        }
        fn program_word(&mut self, addr: usize, word: [u8; 16]) -> Result<(), FlashError> {
            if self.words[addr] != [0xFF; 16] {
                return Err(FlashError::NotErased);
            }
            self.words[addr] = word;
            Ok(())
        }
        fn erase_page(&mut self, page: usize) -> Result<(), FlashError> {
            let wpp = self.geometry().words_per_page();
            for w in &mut self.words[page * wpp..(page + 1) * wpp] {
                *w = [0xFF; 16];
            }
            Ok(())
        }
    }

    #[test]
    fn geometry_counts_words_per_page() {
        let g = Tiny::new().geometry();
        assert_eq!((g.word_bytes, g.page_bytes, g.page_count, g.words_per_page()), (16, 64, 2, 4));
    }

    #[test]
    fn default_record_program_is_word_programs() {
        let mut f = Tiny::new();
        let words = [[1u8; 16], [2u8; 16]];
        f.program_record(1, &words).unwrap();
        assert_eq!(f.read_word(0).unwrap(), [0xFF; 16]);
        assert_eq!(f.read_word(1).unwrap(), [1u8; 16]);
        assert_eq!(f.read_word(2).unwrap(), [2u8; 16]);
        // A second record over the same words: NotErased (each word checked).
        assert_eq!(f.program_record(1, &words), Err(FlashError::NotErased));
        // The half-programmed second record is left torn (word 1 kept its
        // value, the caller must not retry over it blindly).
        assert_eq!(f.read_word(1).unwrap(), [1u8; 16]);
    }
}
