//! no_std firmware meters, one copy: the stack paint / high-water /
//! region-size code and the counting global allocator, so the vector
//! suite and the M0 bench measure with the same code. Everything a run measures is read here; the
//! callers only assert.

#![no_std]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use embedded_alloc::LlffHeap;

// ---------------------------------------------------------------- heap

/// `LlffHeap` plus in-use / peak byte counters (requested sizes, not the
/// allocator's block overhead).
pub struct CountingHeap {
    heap: LlffHeap,
    in_use: AtomicUsize,
    peak: AtomicUsize,
}

/// Heap arena with the alignment LlffHeap's free-list nodes need: the
/// allocator writes node headers into the arena, so a bare
/// `[MaybeUninit<u8>]` (align 1) is aligned only by linker luck.
/// `repr(align(8))` makes it a compile-time property: 8 covers thumbv8m's
/// 4-byte words and any 8-byte node layout. Single field, so offset 0 is
/// the arena's start.
#[repr(align(8))]
pub struct AlignedArena<const N: usize>([MaybeUninit<u8>; N]);

impl<const N: usize> AlignedArena<N> {
    /// Uninitialized arena value for a `static mut`; only its address is
    /// ever used (the heap writes through it). Module-level scope:
    /// `#[entry]`'s generated wrapper does not survive a
    /// fn-local `static mut` raw borrow — and module scope is where it
    /// lives anyway, in .bss. Take the address through a raw pointer
    /// (`&raw mut ARENA as usize`); the single field starts at offset 0.
    pub const UNINIT: Self = Self([MaybeUninit::uninit(); N]);
}

impl CountingHeap {
    pub const fn new() -> Self {
        CountingHeap {
            heap: LlffHeap::empty(),
            in_use: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        }
    }

    /// # Safety
    /// Call once, before the first allocation, with memory nothing else uses.
    pub unsafe fn init(&self, start: usize, size: usize) {
        unsafe { self.heap.init(start, size) }
    }

    pub fn in_use(&self) -> usize {
        self.in_use.load(Relaxed)
    }

    pub fn peak(&self) -> usize {
        self.peak.load(Relaxed)
    }

    /// Start a new peak window at the current in-use level.
    pub fn reset_peak(&self) {
        self.peak.store(self.in_use(), Relaxed);
    }
}

unsafe impl GlobalAlloc for CountingHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { self.heap.alloc(layout) };
        if !p.is_null() {
            let now = self.in_use.fetch_add(layout.size(), Relaxed) + layout.size();
            self.peak.fetch_max(now, Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { self.heap.dealloc(ptr, layout) };
        self.in_use.fetch_sub(layout.size(), Relaxed);
    }
}

// ---------------------------------------------------------------- stack

/// Paint pattern. A word still equal to it was never written since painting.
const PAINT: u32 = 0xC0DE_5EED;
/// Bytes left unpainted below the caller's SP: room for `paint`'s own frame.
const MARGIN: usize = 256;

extern "C" {
    /// cortex-m-rt link.x: lowest stack address (end of .bss/.uninit).
    static _stack_end: u32;
    /// cortex-m-rt link.x: initial SP (top of RAM).
    static _stack_start: u32;
}

fn bottom() -> usize {
    (&raw const _stack_end) as usize
}

pub fn top() -> usize {
    (&raw const _stack_start) as usize
}

/// Paint every stack word from the stack bottom up to `MARGIN` bytes below the
/// current SP. pub, not pub(crate) — a library contract: the CALLER calls
/// it between measured regions (it
/// writes below the live SP, so nothing may run below the caller's frame in
/// between); calibrate() self-checks it first.
#[inline(never)]
pub fn paint() {
    let sp = cortex_m::register::msp::read() as usize;
    let mut p = bottom();
    while p < sp - MARGIN {
        // SAFETY: [bottom, sp - MARGIN) is unused stack (below every live frame).
        unsafe { core::ptr::write_volatile(p as *mut u32, PAINT) };
        p += 4;
    }
}

/// Deepest stack use since the last `paint`, in bytes below the initial SP:
/// scan up from the bottom to the first word that is not the pattern.
#[inline(never)]
pub fn high_water() -> usize {
    let mut p = bottom();
    // SAFETY: reads within the stack region.
    while p < top() && unsafe { core::ptr::read_volatile(p as *const u32) } == PAINT {
        p += 4;
    }
    top() - p
}

/// Stack region size (for the REPORT: what the measured peak is out of).
pub fn stack_region() -> usize {
    top() - bottom()
}

/// Is the word the high-water scan starts at the paint pattern? Callers
/// check this right after `paint` and before measuring: a missing paint
/// (the scan starting at garbage) is a loud failure, never a 0-byte
/// result.
pub fn painted_bottom() -> bool {
    // SAFETY: one read within the stack region.
    unsafe { core::ptr::read_volatile(bottom() as *const u32) == PAINT }
}

// ---------------------------------------------------------------- self-check

/// Both meters against known quantities (run first): a frame with an 8 KiB
/// buffer must read as 8 KiB (+ < 512 B of frame overhead) below the caller's
/// SP, and a 1000-byte box as exactly 1000 heap bytes, released on drop.
pub fn calibrate(heap: &CountingHeap) {
    paint();
    let sp = cortex_m::register::msp::read() as usize;
    deep();
    let below = high_water() - (top() - sp);
    assert!((8192..8192 + 512).contains(&below), "stack meter read {below} B for an 8192 B frame");
    let before = heap.in_use();
    let b = core::hint::black_box(alloc::boxed::Box::new([0u8; 1000]));
    assert_eq!(heap.in_use() - before, 1000, "heap meter");
    drop(b);
    assert_eq!(heap.in_use(), before, "heap meter after free");
}

#[inline(never)]
fn deep() {
    let mut a = [0u8; 8192];
    core::hint::black_box(&mut a);
}
