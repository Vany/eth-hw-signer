//! The watchdog around the parts that block the executor: two thin wrappers that kick it and change nothing else.
use core::cell::Cell;
use core::sync::atomic::{AtomicU32, Ordering};

use bsp_u585::iwdg_task::iwdg_refresh;
use solo_api::seams::Anchor;
use solo_chip::backup;
use solo_chip::region::Region;
use hal::{Flash, FlashError, Geometry};

/// `read_word`s between two kicks: a scan of the whole region kicks 64 times.
const READS_PER_KICK: u32 = 512;

/// The counter's last value as `read` or `bump` gave it: `INFO`'s `counter=`.
static COUNTER: AtomicU32 = AtomicU32::new(0);

/// The rollback counter, kicked at every bump: a wipe on a board whose counter was lost bumps one by one to the
/// old value, and their sum may pass the watchdog's 4 s though each step is bounded.
pub struct KickedCounter(backup::Counter);

impl KickedCounter {
    /// Reads it once: a boot that can't read the manifest may never ask for it, and `INFO` must not say 0 then.
    pub fn new(counter: backup::Counter) -> Self {
        COUNTER.store(counter.read(), Ordering::Relaxed);
        KickedCounter(counter)
    }
}

impl Anchor for KickedCounter {
    fn read(&self) -> u32 {
        let value = self.0.read();
        COUNTER.store(value, Ordering::Relaxed);
        value
    }

    fn bump(&mut self) -> u32 {
        let value = self.0.bump();
        iwdg_refresh();
        COUNTER.store(value, Ordering::Relaxed);
        value
    }
}

/// `INFO`'s `counter=`.
pub fn counter() -> u32 {
    COUNTER.load(Ordering::Relaxed)
}

/// The store's flash, kicked at every page erase and every 512th word read, whatever the address.
pub struct KickedFlash {
    region: Region,
    /// Reads since the last kick.
    reads: Cell<u32>,
}

impl KickedFlash {
    pub fn new(region: Region) -> Self {
        KickedFlash { region, reads: Cell::new(0) }
    }
}

impl Flash for KickedFlash {
    fn geometry(&self) -> Geometry {
        self.region.geometry()
    }

    fn read_word(&self, addr: usize) -> Result<[u8; 16], FlashError> {
        let reads = (self.reads.get() + 1) % READS_PER_KICK;
        self.reads.set(reads);
        if reads == 0 {
            iwdg_refresh();
        }
        self.region.read_word(addr)
    }

    fn program_word(&mut self, addr: usize, word: [u8; 16]) -> Result<(), FlashError> {
        self.region.program_word(addr, word)
    }

    fn erase_page(&mut self, page: usize) -> Result<(), FlashError> {
        let erased = self.region.erase_page(page);
        iwdg_refresh();
        erased
    }

    fn program_record(&mut self, addr: usize, words: &[[u8; 16]]) -> Result<(), FlashError> {
        self.region.program_record(addr, words)
    }

    fn power_stable(&mut self) {
        self.region.power_stable()
    }
}
