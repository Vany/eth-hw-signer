//! bench-u585: the M0 BLS benchmark firmware for the STM32U585CIU6 board.
//! Boots the board support, prints the chip and clock identity, runs the
//! bench core over the reference vectors with the DWT cycle counter, and
//! writes the whole report — from the `M0 chip …` and `M0 clock …` lines
//! to the final `M0 PASS` / `M0 FAIL …` line — into one RAM buffer. That
//! buffer goes to RTT at once, and stays in RAM: once USB CDC is up, each
//! time the host sends a byte the same report is written back over CDC
//! (the read endpoint wakes the firmware — no timers, no polling).
#![no_std]
#![no_main]

use bsp_u585::Board;
use core::fmt::Write;
use cortex_m_rt::{exception, ExceptionFrame};
use embassy_executor::{main, task, Spawner};
use fw_measure::{AlignedArena, CountingHeap};
use m0_bench_core::Clock;

/// The whole report fits here: identity lines, three op lines, vector and
/// meter lines, the verdict.
const REPORT_BYTES: usize = 1024;

/// The report, built once ([`build_report`]) and written to RTT and CDC.
static mut REPORT: heapless::String<REPORT_BYTES> = heapless::String::new();

/// Heap arena for the counting allocator (the bench's own heap).
const HEAP_BYTES: usize = 64 * 1024;

#[global_allocator]
static HEAP: CountingHeap = CountingHeap::new();

/// The arena (module level: the entry wrapper does not survive a
/// fn-local `static mut` raw borrow, and module scope is where it lives
/// anyway — .bss).
static mut ARENA: AlignedArena<HEAP_BYTES> = AlignedArena::UNINIT;

/// The bench's clock: the board's DWT cycle counter at the HAL's SYSCLK.
/// µs are computed from that SYSCLK, never from a constant.
struct BoardClock<'a> {
    board: &'a Board,
}

impl Clock for BoardClock<'_> {
    fn now(&self) -> Option<u32> {
        Some(self.board.cycles())
    }

    fn hz(&self) -> Option<u32> {
        Some(self.board.sysclk_hz())
    }
}

/// A report writer that never truncates silently: a full buffer is a loud
/// failure (the report is the deliverable of the bench day).
struct Loud<'a>(&'a mut heapless::String<REPORT_BYTES>);

impl core::fmt::Write for Loud<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.write_str(s).map_err(|_| {
            panic!("M0 report buffer full: {REPORT_BYTES} bytes is not enough for the report")
        })
    }
}

/// Build the WHOLE report, once: the identity lines, then the bench
/// core's lines, ending with the `M0 PASS` / `M0 FAIL …` line. Returns
/// whether every check passed.
fn build_report(board: &Board) -> bool {
    // SAFETY: the one-time mutable borrow; only this function writes the
    // buffer, and it returns before anyone reads it.
    let report = unsafe { &mut *(&raw mut REPORT) };
    report.clear();
    let mut out = Loud(report);
    let (dev_id, rev_id) = board.idcode();
    let _ = writeln!(out, "M0 chip dev_id=0x{dev_id:x} rev_id=0x{rev_id:x}");
    let _ = writeln!(out, "M0 clock sysclk_hz={} hse_hz={}", board.sysclk_hz(), board.hse_hz());
    let clock = BoardClock { board };
    m0_bench_core::run(&clock, &HEAP, &mut out)
}

/// The USB device task: run the bus forever (the CDC class's endpoints
/// are serviced by its events).
#[task]
async fn usb_run(mut device: bsp_u585::UsbDevice) {
    device.run().await
}

/// Write the report over CDC in packets (a bulk transfer ends with a
/// short packet; an exact multiple of the packet size needs a zero-length
/// one). Losing the host mid-write is not an error: the caller's loop
/// waits for it to ask again.
async fn write_report(cdc: &mut bsp_u585::CdcAcm, report: &str) {
    let max = cdc.max_packet_size() as usize;
    let mut start = 0;
    while start < report.len() {
        let end = (start + max).min(report.len());
        if cdc.write_packet(&report.as_bytes()[start..end]).await.is_err() {
            return;
        }
        start = end;
    }
    if !report.is_empty() && report.len() % max == 0 {
        let _ = cdc.write_packet(&[]).await;
    }
}

#[main]
async fn main(spawner: Spawner) {
    // The arena's address through a raw pointer (no &mut to a static
    // mut), and its alignment as a boot-time property, not luck.
    let arena = (&raw mut ARENA) as usize;
    assert_eq!(arena % 8, 0, "heap arena alignment");
    // SAFETY: once, before any allocation; ARENA is used by nothing else.
    unsafe { HEAP.init(arena, HEAP_BYTES) }

    let board = bsp_u585::init(bsp_u585::HSE_HZ);
    // Build the report (blocking), then send it to RTT at once.
    build_report(&board);
    // SAFETY: shared read of the finished report.
    let report = unsafe { &*(&raw const REPORT) };
    rtt_target::rprint!("{}", report);
    // Then USB CDC: each byte the host sends is answered with the same
    // report (event-driven: the read endpoint wakes the task).
    spawner.spawn(usb_run(board.usb)).expect("spawn usb task");
    let mut cdc = board.cdc;
    let mut buf = [0u8; 64];
    loop {
        match cdc.read_packet(&mut buf).await {
            Ok(_) => write_report(&mut cdc, report).await,
            Err(_) => cdc.wait_connection().await,
        }
    }
}

#[exception]
unsafe fn HardFault(ef: &ExceptionFrame) -> ! {
    panic!("M0 FAIL HardFault: {:?}", ef)
}

#[exception]
unsafe fn DefaultHandler(irq: i16) -> ! {
    panic!("M0 FAIL unexpected exception {}", irq)
}
