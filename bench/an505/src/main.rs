//! bench-an505: the M0 bench QEMU smoke. Runs m0-bench-core
//! over the reference vectors on a Cortex-M33 under QEMU mps2-an505 with
//! semihosting. The clock returns None — the run proves function, not
//! timing (the report's `cycles=n/a (qemu: function only, not timing)`
//! lines). Exit status: 0 iff M0 PASS, 1 on any failure, panic or fault.
#![no_std]
#![no_main]

use cortex_m_rt::{entry, exception, ExceptionFrame};
use cortex_m_semihosting::{debug, hprintln};
use fw_measure::{AlignedArena, CountingHeap};
use m0_bench_core::Clock;

/// Heap arena for the counting allocator (the bench's own heap; the
/// peak it reports is this bench window's).
const HEAP_BYTES: usize = 64 * 1024;

#[global_allocator]
static HEAP: CountingHeap = CountingHeap::new();

/// The arena (module level: `#[entry]`'s generated wrapper does not survive
/// a fn-local `static mut` raw borrow, and module scope is where it lives
/// anyway — .bss).
static mut ARENA: AlignedArena<HEAP_BYTES> = AlignedArena::UNINIT;

/// QEMU has no cycle counter wired to this target: no real clock.
struct NoClock;
impl Clock for NoClock {
    fn now(&self) -> Option<u32> {
        None
    }
    fn hz(&self) -> Option<u32> {
        None
    }
}

/// Semihosting stdout as the bench's `fmt::Write` (cortex-m-semihosting's
/// HostStream already implements it; each write_str is one SYS_WRITE0).
struct ShOut(cortex_m_semihosting::hio::HostStream);
impl core::fmt::Write for ShOut {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.write_str(s)
    }
}

#[entry]
fn main() -> ! {
    // The arena's address through a raw pointer (no &mut to a static
    // mut), and its alignment as a boot-time property, not luck.
    let arena = (&raw mut ARENA) as usize;
    assert_eq!(arena % 8, 0, "heap arena alignment");
    // SAFETY: once, before any allocation; ARENA is used by nothing else.
    unsafe { HEAP.init(arena, HEAP_BYTES) }
    let mut out = ShOut(cortex_m_semihosting::hio::hstdout().expect("semihosting stdout"));
    let ok = m0_bench_core::run(&NoClock, &HEAP, &mut out);
    if ok {
        debug::exit(debug::EXIT_SUCCESS);
    } else {
        debug::exit(debug::EXIT_FAILURE);
    }
    loop {}
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    // The last line stays an M0 FAIL line: a panic is a failing check.
    hprintln!("M0 FAIL panic: {}", info);
    debug::exit(debug::EXIT_FAILURE);
    loop {}
}

#[exception]
unsafe fn HardFault(ef: &ExceptionFrame) -> ! {
    hprintln!("M0 FAIL HardFault: {:?}", ef);
    debug::exit(debug::EXIT_FAILURE);
    loop {}
}

#[exception]
unsafe fn DefaultHandler(irq: i16) -> ! {
    hprintln!("M0 FAIL unexpected exception {}", irq);
    debug::exit(debug::EXIT_FAILURE);
    loop {}
}
