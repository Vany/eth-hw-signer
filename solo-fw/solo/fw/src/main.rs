//! solo-fw: the SOLO test image for the STM32U585CIU6 board. Everything in one firmware: `chip`, `store`, `lean`,
//! `duty`, `signer`, spoken to over USB with the frames of `solo_api::wire` (RUN.md). It adds no rule of its own: it
//! wires the parts, runs the loop and prints on `INFO` what this image lacks.
//!
//! This is the SOLO firmware alone: no lease, no voting, no mode switch.
#![no_std]
#![no_main]

// The test doubles of test_parts.rs stand in for what the product needs first.
#[cfg(not(feature = "test-image"))]
compile_error!("the product image needs sealing, admin signatures and the lock first");

mod frame;
mod info;
mod test_parts;
mod watchdog;

use core::arch::asm;
use core::future::Future;
use core::mem::MaybeUninit;
use cortex_m::peripheral::SCB;
use cortex_m::register::msplim;
use embassy_executor::{main, task, Spawner};
use embassy_stm32::pac::ICACHE;
use embassy_time::{Duration, Timer, with_timeout};
use frame::{FrameReader, Push, REPLY_LEN};
use solo_api::seams::{BoardState, Store, Tick};
use solo_api::wire::{self, HEADER_LEN};
use solo_api::{KeyId, K_MAX, Refusal};
use solo_chip::backup;
use solo_chip::clock::Uptime;
use solo_chip::entropy::Trng;
use solo_chip::level::rdp_level;
use solo_chip::region::Region;
use solo_signer::{Parts, Platform};
use solo_store::SoloStore;
use test_parts::{TestAdmin, TestVault};
use watchdog::{KickedCounter, KickedFlash};

/// The board as the signer sees it: the parts below, each the real one of this image or a test double.
struct Board;

impl Platform for Board {
    type Store = SoloStore<KickedFlash, KickedCounter, backup::Registers>;
    type Lean = solo_lean::LeanXmss;
    type Duties = solo_duty::IzarDuties;
    type Vault = TestVault;
    type Admin = TestAdmin;
    type Tick = Uptime;
    type Entropy = Trng;
}

type Signer = solo_signer::Signer<Board>;

/// The signer with its store: about 150 KB. Unwritten until boot sets it, once: `Some` over the store, or `None` when a
/// part didn't come. A `None` initializer would lie in `.data`, 150 KB of zeros copied from flash at every boot.
static mut SIGNER: MaybeUninit<Option<Signer>> = MaybeUninit::uninit();
/// The frame buffer and the reply buffer: too big for a future, borrowed by main's task alone.
static mut FRAME: [u8; wire::MAX_PAYLOAD] = [0; wire::MAX_PAYLOAD];
static mut REPLY: [u8; REPLY_LEN] = [0; REPLY_LEN];

/// The signer boot set; `None` for good when a part didn't come. Called after the one write.
unsafe fn signer() -> Option<&'static mut Signer> {
    (*(&raw mut SIGNER)).assume_init_mut().as_mut()
}

/// The frame reader over the frame buffer.
unsafe fn reader() -> FrameReader<'static> {
    FrameReader::new(&mut *(&raw mut FRAME))
}

/// The reply buffer.
unsafe fn reply() -> &'static mut [u8; REPLY_LEN] {
    &mut *(&raw mut REPLY)
}

/// What a board without a signer keeps from the boot: the uptime it may still have, and the parts that gave none.
struct Boot<'a> {
    uptime: Option<&'a Uptime>,
    faults: &'a [&'a str],
}

/// `SCB_CCR.STKOFHFNMIGN`: HardFault and NMI may push their frames below the stack limit.
const STKOFHFNMIGN: u32 = 1 << 10;

#[task]
async fn usb_run(mut device: bsp_u585::UsbDevice) {
    device.run().await
}

/// The size of a task's future, the type the arena holds. `#[task]` keeps the async fn as `__<name>_task`; the token of
/// the fn it hands out names the closure around it instead. A size read here, not estimated.
const fn fut_size<A, F: Future>(_task: fn(A) -> F) -> usize {
    core::mem::size_of::<F>()
}

const MAIN_FUT: usize = fut_size(____embassy_main_task);
const USB_FUT: usize = fut_size(__usb_run_task);
/// The arena `embassy-executor` builds with (Cargo.toml, `task-arena-size-32768`). A future that doesn't fit panics
/// at the spawn, on the board only: the build says it instead.
const ARENA: usize = 32_768;
/// What else the arena holds: the watchdog task's future, the three tasks' headers and their alignment.
const ARENA_REST: usize = 1024;
const _: () = assert!(MAIN_FUT + USB_FUT + ARENA_REST <= ARENA, "the tasks' futures exceed the arena");

/// The stack may grow down to 256 bytes above the end of `.bss` and `.uninit`, rounded to 8: an overflow is a
/// fault, never silent damage to a static.
fn stack_limit() {
    extern "C" {
        static __ebss: u8;
        static __euninit: u8;
    }
    let end = (core::ptr::addr_of!(__ebss) as usize).max(core::ptr::addr_of!(__euninit) as usize);
    // SAFETY: one write of a core register, read-modify-write; nothing else has the core peripherals.
    unsafe {
        (*SCB::PTR).ccr.modify(|ccr| ccr | STKOFHFNMIGN);
    }
    // SAFETY: the stack limit register, set once; below it nothing of this image may write.
    unsafe {
        msplim::write(((end + 256 + 7) & !7) as u32);
    }
}

#[main]
async fn main(spawner: Spawner) {
    bsp_u585::start_systick();
    bsp_u585::boot_gate();
    stack_limit();
    bsp_u585::breadcrumb_with(|bc| {
        bc.stage = 1;
        bc.boots = bc.boots.saturating_add(1);
        bc.persisted = 0;
    });
    bsp_u585::iwdg_task::start_iwdg_before_measure();
    let board = bsp_u585::init_with(bsp_u585::ClockPlan::HsePll1 { hse_hz: bsp_u585::HSE_HZ });
    ICACHE.cr().modify(|w| w.set_en(true));
    let bsp_u585::Board { usb, cdc, rng, .. } = board;
    let (region, domain, uptime) = (Region::take(), backup::backup(), Uptime::start());
    let trng = Trng::new(rng);
    let rdp = rdp_level();
    // Without its USB and watchdog tasks the board is useless: start over.
    if spawner.spawn(usb_run(usb)).is_err() || spawner.spawn(bsp_u585::iwdg_task::iwdg_kick()).is_err() {
        SCB::sys_reset();
    }
    let mut faults = [""; 3];
    let missing = [region.is_none().then_some("region"), domain.is_none().then_some("backup"), uptime.is_none().then_some("clock")];
    let failed = faults.iter_mut().zip(missing.into_iter().flatten()).map(|(slot, fault)| *slot = fault).count();
    // SAFETY: the two buffers belong to this task alone.
    let (mut reader, reply) = unsafe { (reader(), reply()) };
    match (region, domain, uptime) {
        (Some(region), Some((counter, registers)), Some(uptime)) => {
            open_signer(region, counter, registers, uptime, trng, rdp);
            run(cdc, &mut reader, reply, unsafe { signer() }, Boot { uptime: None, faults: &[] }).await
        }
        // A part that didn't come leaves no signer: frozen, and `INFO` says which.
        (_, _, uptime) => {
            // SAFETY: the static's one write, as `open_signer` makes the other.
            unsafe {
                (*(&raw mut SIGNER)).write(None);
            }
            run(cdc, &mut reader, reply, unsafe { signer() }, Boot { uptime: uptime.as_ref(), faults: &faults[..failed] }).await
        }
    }
}

/// The store and the signer are built by value, in a frame of their own that is gone before the loop runs.
#[inline(never)]
fn open_signer(region: Region, counter: backup::Counter, registers: backup::Registers, uptime: Uptime, trng: Trng, rdp: u8) {
    let parts = Parts { store: SoloStore::open(KickedFlash::new(region), KickedCounter::new(counter), registers, rdp), lean: solo_lean::LeanXmss, duties: solo_duty::IzarDuties, vault: TestVault, admin: TestAdmin, tick: uptime, entropy: trng };
    // SAFETY: written once here, before any task reads it, and read by main only.
    unsafe {
        (*(&raw mut SIGNER)).write(Some(solo_signer::Signer::new(parts)));
    }
}

/// Every USB write has this long; one that fails or times out drops the rest of its reply.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// Without a byte for this long the reader is silent and the store gets `idle`, here and nowhere else.
const SILENCE: Duration = Duration::from_millis(500);
/// Between `RESET`'s reply and the reset.
const RESET_DELAY: Duration = Duration::from_millis(50);
/// One packet at most: the CDC endpoint's size (bsp-u585).
const PACKET: usize = 64;

/// Reads until the board resets; one request at a time, answered before the next is read.
async fn run(
    mut cdc: bsp_u585::CdcAcm,
    reader: &mut FrameReader<'static>,
    reply: &'static mut [u8; REPLY_LEN],
    mut signer: Option<&'static mut Signer>,
    boot: Boot<'_>,
) {
    let mut packet = [0u8; PACKET];
    loop {
        match with_timeout(SILENCE, cdc.read_packet(&mut packet)).await {
            Ok(Ok(n)) => arrived(&mut cdc, reader, reply, signer.as_deref_mut(), &boot, &packet[..n]).await,
            // A lost connection: silent, then waiting for it while the store's idle work goes on.
            Ok(Err(_)) => {
                forget(reader, &mut packet);
                while !matches!(with_timeout(SILENCE, cdc.wait_connection()).await, Ok(())) {
                    idle(signer.as_deref_mut());
                }
            }
            Err(_) => {
                forget(reader, &mut packet);
                idle(signer.as_deref_mut());
            }
        }
    }
}

/// Silence. A half import's bytes stay neither in the frame buffer nor in the last packet.
fn forget(reader: &mut FrameReader<'_>, packet: &mut [u8; PACKET]) {
    reader.silence();
    packet.fill(0);
    core::hint::black_box(&*packet);
}

fn idle(signer: Option<&mut Signer>) {
    if let Some(signer) = signer {
        signer.idle();
    }
}

/// One reply as packets of the endpoint's size; one that fills its last packet is followed by an empty one.
async fn put(cdc: &mut bsp_u585::CdcAcm, bytes: &[u8]) {
    let max = usize::from(cdc.max_packet_size());
    if max == 0 {
        return;
    }
    for packet in bytes.chunks(max) {
        if !matches!(with_timeout(WRITE_TIMEOUT, cdc.write_packet(packet)).await, Ok(Ok(()))) {
            return;
        }
    }
    if !bytes.is_empty() && bytes.len() % max == 0 {
        let _ = with_timeout(WRITE_TIMEOUT, cdc.write_packet(&[])).await;
    }
}

/// One packet. `DFU` and line ends while no frame is open is chiptest's `DFU`; then its bytes, a frame at a time,
/// each answered before the next is read.
async fn arrived(
    cdc: &mut bsp_u585::CdcAcm,
    reader: &mut FrameReader<'_>,
    reply: &mut [u8; REPLY_LEN],
    mut signer: Option<&mut Signer>,
    boot: &Boot<'_>,
    bytes: &[u8],
) {
    if !reader.is_open() && bytes.strip_prefix(b"DFU").is_some_and(|rest| !rest.is_empty() && rest.iter().all(|&b| b == b'\r' || b == b'\n')) {
        // `go_dfu` 2 lets `boot_gate` enter the ROM on the next boot, before the MPU and the clock security are on.
        bsp_u585::breadcrumb_with(|bc| bc.go_dfu = 2);
        SCB::sys_reset();
    }
    for &byte in bytes {
        let (cmd, result) = match reader.push(byte) {
            Push::Pending => continue,
            Push::TooLong => (None, Err(Refusal::BadFrame)),
            Push::Frame(cmd, payload) => {
                // Sixteen POP frames can lie in one 64-byte packet, each up to 0.36 s of work, and a free endpoint lets put return without a yield.
                bsp_u585::iwdg_task::iwdg_refresh();
                let result = handle(cmd, payload, signer.as_deref_mut(), reply, boot);
                // An import carries the seeds in the clear.
                if cmd == wire::ADMIN {
                    reader.wipe();
                }
                wipe_stack();
                (Some(cmd), result)
            }
        };
        let len = frame::reply(reply, result);
        put(cdc, &reply[..len]).await;
        if cmd == Some(wire::RESET) && result.is_ok() {
            Timer::after(RESET_DELAY).await;
            SCB::sys_reset();
        }
    }
}

/// §7.4: zeros on the free stack, from its limit up to this frame: all that `handle` and what it called have used. The
/// parts wipe their own secrets; this takes the copies they can't reach. Not the caller's frame, not the registers.
#[inline(never)]
fn wipe_stack() {
    // SAFETY: only free stack is written: above the limit `stack_limit` set, below the stack pointer, both 8-aligned. An
    // interrupt in between uses the same room, but is done with it before the next write here.
    unsafe {
        asm!(
            "mrs {at}, MSPLIM",
            "mov {end}, sp",
            "bic {end}, {end}, #7",
            "2:",
            "cmp {at}, {end}",
            "bhs 3f",
            "strd {zero}, {zero}, [{at}], #8",
            "b 2b",
            "3:",
            at = out(reg) _,
            end = out(reg) _,
            zero = in(reg) 0u32,
            options(nostack),
        );
    }
}

/// `INFO` and `RESET` are answered here, a payload on either refused; every other command is the signer's, which
/// answers one it doesn't know `BadRequest`. Without a signer everything but those two is `BoardFrozen`. Never
/// inlined: its frame, and all below it, is what `wipe_stack` reaches.
#[inline(never)]
fn handle(cmd: u8, payload: &[u8], mut signer: Option<&mut Signer>, reply: &mut [u8; REPLY_LEN], boot: &Boot<'_>) -> Result<usize, Refusal> {
    if matches!(cmd, wire::INFO | wire::RESET) && !payload.is_empty() {
        return Err(Refusal::BadRequest);
    }
    let (_, body) = reply.split_at_mut(HEADER_LEN);
    let body: &mut [u8; wire::MAX_REPLY] = body.try_into().map_err(|_| Refusal::CommitFailed)?;
    match cmd {
        wire::INFO => info_text(body, signer.as_deref_mut(), boot).ok_or(Refusal::CommitFailed),
        wire::RESET => Ok(0),
        _ => signer.ok_or(Refusal::BoardFrozen)?.handle(cmd, payload, body),
    }
}

/// The board as the store shows it; frozen with the boot's faults when no signer was made.
fn info_text(out: &mut [u8], signer: Option<&mut Signer>, boot: &Boot<'_>) -> Option<usize> {
    let (serial, build, rdp) = (bsp_u585::usb_serial(), env!("BUILD_GIT_SHA"), rdp_level());
    let Some(signer) = signer else {
        return info::text(
            out,
            &info::Values {
                board_id: &[0; 32],
                board_state: "frozen",
                freeze: "-",
                counter: 0,
                last_order: 0,
                keys: &[],
                stuck_segments: 0,
                cuts: 0,
                wait_ms: 0,
                uptime_ms: boot.uptime.map_or(0, |uptime| uptime.now_ms()),
                serial,
                build,
                rdp,
                faults: boot.faults,
            },
        );
    };
    // Clock before pacing is read, so a host that polls INFO still sees the wait fall.
    signer.clock();
    let now = signer.parts().tick.now_ms();
    let parts = signer.parts();
    let store = &parts.store;
    let state = store.state();
    let (mut keys, mut used) = ([0u8; K_MAX], 0);
    for slot in 0..K_MAX as KeyId {
        if store.key(slot).is_some() {
            keys[used] = slot;
            used += 1;
        }
    }
    // All zero while the board awaits provisioning and whenever there is no identity: solo-host copies it on.
    let board_id = match (state, store.identity()) {
        (BoardState::AwaitProvisioning, _) | (_, None) => &[0; 32],
        (_, Some(identity)) => &identity.board_id,
    };
    info::text(
        out,
        &info::Values {
            board_id,
            board_state: info::board_state(state),
            freeze: info::freeze(state),
            counter: watchdog::counter(),
            last_order: signer.last_order(),
            keys: &keys[..used],
            stuck_segments: store.stuck_segments(),
            cuts: store.pacing().0,
            wait_ms: store.pacing().1,
            uptime_ms: now,
            serial,
            build,
            rdp,
            faults: &[],
        },
    )
}
