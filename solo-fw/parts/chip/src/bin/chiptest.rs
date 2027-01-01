//! chiptest: the test image of `solo-chip` for the STM32U585CIU6 board. It
//! shows each driver on the real board over USB CDC (RUN.md): `REPORT`,
//! `MARK`, `BUMPS`, `TEST`, `CLEAN`, `RESET`, `DFU`. A command is one packet of text;
//! an answer is lines ending in `END` + newline, each packet written with a
//! 2 s timeout so that a host which stops reading doesn't block the loop.
//!
//! It is the only image with `CLEAN`, the one command that resets the backup
//! domain. No `boot_log`: it reads flash outside the guarded read.
#![no_std]
#![no_main]

use core::fmt::{self, Write};

use cortex_m::peripheral::{DWT, SCB};
use embassy_executor::{main, task, Spawner};
use embassy_stm32::pac::{DBGMCU, FLASH, ICACHE, RCC};
use embassy_time::{Duration, Timer, with_timeout};
use hal::{Flash, FlashError};
use solo_api::seams::{Anchor, Entropy, Register, Retained, Tick};
use solo_chip::backup::{self, Counter, Registers};
use solo_chip::clock::Uptime;
use solo_chip::entropy::Trng;
use solo_chip::level::rdp_level;
use solo_chip::region::Region;

/// `MARK` writes "SOLO" into `Next`; `kept` is whether it was there at boot.
const MARK_NEXT: u32 = 0x534F_4C4F;
const MARK_LAST: u32 = 0x4C41_5354;
const MARK_SEGMENTS: u32 = 0x5345_474D;
const MARK_CUTS: u32 = 0x4355_5453;
/// The region's first address and word size as the store uses them: the test computes
/// physical addresses from them, not through `Region`.
const REGION_BASE: usize = 0x080C_0000;
const WORD: usize = 16;
const PAGE: usize = 8192;
const BLANK: [u8; 16] = [0xFF; 16];
/// The chip's own ECC test words: a two-bit error and a one-bit error.
const TWO_BIT: usize = 0x0BFA_1F80;
const ONE_BIT: usize = 0x0BFA_1F00;
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// A fixed text buffer `core::fmt` writes into; what doesn't fit is dropped.
struct Text {
    buf: [u8; 1024],
    len: usize,
}

impl Text {
    const fn new() -> Self {
        Text { buf: [0; 1024], len: 0 }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(self.buf.get(..self.len).unwrap_or(&[])).unwrap_or("")
    }

    fn clear(&mut self) {
        self.len = 0;
    }
}

impl Write for Text {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        if let (Some(room), Some(bytes)) = (self.buf.get_mut(self.len..self.len + n), s.as_bytes().get(..n)) {
            room.copy_from_slice(bytes);
        }
        self.len += n;
        Ok(())
    }
}

/// One answer line, its newline already at the end, as packets of `max_packet_size` bytes, 2 s each.
async fn put_line(cdc: &mut bsp_u585::CdcAcm, line: &str) {
    let max = cdc.max_packet_size() as usize;
    if max == 0 {
        return;
    }
    for packet in line.as_bytes().chunks(max) {
        if !matches!(with_timeout(WRITE_TIMEOUT, cdc.write_packet(packet)).await, Ok(Ok(()))) {
            return;
        }
    }
}

/// The line that ends every answer.
async fn end(cdc: &mut bsp_u585::CdcAcm) {
    put_line(cdc, "END\n").await
}

/// One formatted line of an answer, through the reusable `Text`; the newline goes into the same buffer.
macro_rules! line {
    ($cdc:expr, $text:expr, $($arg:tt)*) => {{
        $text.clear();
        let _ = write!($text, $($arg)*);
        let _ = $text.write_str("\n");
        put_line($cdc, $text.as_str()).await;
    }};
}

/// Words of the region that are not blank, and of those that raise `EccNmi`.
/// The watchdog is kicked per page: the executor is blocked here.
fn scan(region: &Region) -> (usize, usize) {
    let (mut nonblank, mut unreadable) = (0, 0);
    for word in 0..solo_chip::map::WORD_COUNT {
        match region.read_word(word) {
            Ok(read) if read == BLANK => {}
            Ok(_) => nonblank += 1,
            Err(_) => unreadable += 1,
        }
        if word.is_multiple_of(solo_chip::map::PAGE_BYTES / WORD) {
            bsp_u585::iwdg_task::iwdg_refresh();
        }
    }
    (nonblank, unreadable)
}

#[task]
async fn usb_run(mut device: bsp_u585::UsbDevice) {
    device.run().await
}

/// What the commands work on, taken once at boot.
struct State {
    region: Option<Region>,
    backup: Option<(Counter, Registers)>,
    uptime: Option<Uptime>,
    trng: Trng,
    /// `Next` held the `MARK` pattern at boot: the backup domain has lived since a `MARK`.
    kept: bool,
    idcode: u32,
}

/// Everything the drivers need, in this order: boot gate, watchdog, init, then
/// the instruction cache (before `take()`), then the MPU region, the backup domain, the clock.
fn bring_up(spawner: &Spawner) -> (State, bsp_u585::CdcAcm) {
    bsp_u585::start_systick();
    bsp_u585::boot_gate();
    bsp_u585::breadcrumb_with(|bc| {
        bc.stage = 1;
        bc.boots = bc.boots.saturating_add(1);
    });
    bsp_u585::iwdg_task::start_iwdg_before_measure();
    let board = bsp_u585::init_with(bsp_u585::ClockPlan::HsePll1 { hse_hz: bsp_u585::HSE_HZ });
    ICACHE.cr().modify(|w| w.set_en(true));
    let idcode = DBGMCU.idcode().read().0;
    let region = Region::take();
    let backup = backup::backup();
    let uptime = Uptime::start();
    let kept = backup.as_ref().is_some_and(|(_, registers)| registers.get(Register::Next) == MARK_NEXT);
    let trng = Trng::new(board.rng);
    let (usb, cdc) = (board.usb, board.cdc);
    // Without its USB and watchdog tasks the board is useless: start over.
    if spawner.spawn(usb_run(usb)).is_err() || spawner.spawn(bsp_u585::iwdg_task::iwdg_kick()).is_err() {
        SCB::sys_reset();
    }
    (State { region, backup, uptime, trng, kept, idcode }, cdc)
}

#[main]
async fn main(spawner: Spawner) {
    let (mut state, mut cdc) = bring_up(&spawner);
    let mut buf = [0u8; 64];
    loop {
        match cdc.read_packet(&mut buf).await {
            Ok(n) => handle(&mut cdc, &mut state, buf.get(..n).unwrap_or(&[])).await,
            Err(_) => cdc.wait_connection().await,
        }
    }
}

/// The command without its line end.
fn command(packet: &[u8]) -> &[u8] {
    let mut end = packet.len();
    while let Some(&last) = packet.get(end.wrapping_sub(1)) {
        if last == b'\n' || last == b'\r' {
            end -= 1;
        } else {
            break;
        }
    }
    packet.get(..end).unwrap_or(&[])
}

async fn handle(cdc: &mut bsp_u585::CdcAcm, state: &mut State, packet: &[u8]) {
    match command(packet) {
        b"REPORT" => report(cdc, state).await,
        b"MARK" => mark(cdc, state).await,
        b"BUMPS" => bumps(cdc, state).await,
        b"TEST" => test(cdc, state).await,
        b"CLEAN" => clean(cdc, state).await,
        // The watchdog task keeps running through the 50 ms.
        b"RESET" => {
            end(cdc).await;
            Timer::after(Duration::from_millis(50)).await;
            SCB::sys_reset();
        }
        // `go_dfu` 2 lets `boot_gate` enter the ROM on the next boot, before the MPU and
        // the clock security system are on: entering it directly would switch the crystal off.
        b"DFU" => {
            bsp_u585::breadcrumb_with(|bc| bc.go_dfu = 2);
            SCB::sys_reset();
        }
        other => {
            let mut text = Text::new();
            line!(cdc, text, "unknown command: {}", Hex(other));
            end(cdc).await;
        }
    }
}

/// Lowercase hex, for text that may not be UTF-8.
struct Hex<'a>(&'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

async fn report(cdc: &mut bsp_u585::CdcAcm, state: &mut State) {
    let mut text = Text::new();
    line!(cdc, text, "build={}", env!("BUILD_GIT_SHA"));
    line!(cdc, text, "serial={}", bsp_u585::usb_serial());
    line!(cdc, text, "idcode=0x{:08x}", state.idcode);
    line!(cdc, text, "rdp={}", rdp_level());
    line!(cdc, text, "bdcr=0x{:08x}", RCC.bdcr().read().0);
    match &state.backup {
        Some((counter, registers)) => {
            line!(cdc, text, "counter={}", counter.read());
            line!(cdc, text, "next=0x{:08x}", registers.get(Register::Next));
            line!(cdc, text, "last=0x{:08x}", registers.get(Register::Last));
            line!(cdc, text, "segments=0x{:08x}", registers.get(Register::Segments));
            line!(cdc, text, "cuts=0x{:08x}", registers.get(Register::Cuts));
        }
        None => line!(cdc, text, "counter=- next=- last=- segments=- cuts=-"),
    }
    line!(cdc, text, "kept={}", if state.kept { "yes" } else { "no" });
    match &state.region {
        Some(region) => {
            let (nonblank, unreadable) = scan(region);
            let name = if unreadable > 0 {
                "unreadable"
            } else if nonblank > 0 {
                "used"
            } else {
                "blank"
            };
            line!(cdc, text, "region={name} nonblank={nonblank} unreadable={unreadable}");
        }
        // The MPU could not be set up: nothing of the region can be read.
        None => line!(cdc, text, "region=none nonblank=- unreadable=-"),
    }
    match &state.uptime {
        Some(uptime) => line!(cdc, text, "uptime_ms={}", uptime.now_ms()),
        None => line!(cdc, text, "uptime_ms=-"),
    }
    line!(cdc, text, "icache=0x{:08x}", ICACHE.cr().read().0);
    end(cdc).await;
}

async fn mark(cdc: &mut bsp_u585::CdcAcm, state: &mut State) {
    let mut text = Text::new();
    let Some((counter, registers)) = state.backup.as_mut() else {
        line!(cdc, text, "no backup domain");
        end(cdc).await;
        return;
    };
    registers.set(Register::Next, MARK_NEXT);
    registers.set(Register::Last, MARK_LAST);
    registers.set(Register::Segments, MARK_SEGMENTS);
    registers.set(Register::Cuts, MARK_CUTS);
    let mut value = counter.read();
    for _ in 0..3 {
        value = counter.bump();
    }
    line!(cdc, text, "counter={value}");
    line!(cdc, text, "next=0x{:08x}", registers.get(Register::Next));
    line!(cdc, text, "last=0x{:08x}", registers.get(Register::Last));
    line!(cdc, text, "segments=0x{:08x}", registers.get(Register::Segments));
    line!(cdc, text, "cuts=0x{:08x}", registers.get(Register::Cuts));
    end(cdc).await;
}

/// 1000 steps of the counter, each exactly one, and their cycles: a wipe steps it one by one (§6.6).
async fn bumps(cdc: &mut bsp_u585::CdcAcm, state: &mut State) {
    let mut text = Text::new();
    let Some((counter, _)) = state.backup.as_mut() else {
        line!(cdc, text, "no backup domain");
        end(cdc).await;
        return;
    };
    let first = counter.read();
    let (mut last, mut wrong) = (first, None);
    let start = DWT::cycle_count();
    for step in 1..=1000u32 {
        let got = counter.bump();
        if Some(got) != last.checked_add(1) {
            wrong = Some((step, got));
            break;
        }
        last = got;
        if step.is_multiple_of(100) {
            bsp_u585::iwdg_task::iwdg_refresh();
        }
    }
    let cycles = DWT::cycle_count().wrapping_sub(start);
    match wrong {
        Some((step, got)) => line!(cdc, text, "FAIL bumps at {step} got {got} want {}", u64::from(last) + 1),
        None => line!(cdc, text, "bumps=1000 first={first} last={last} cycles={cycles}"),
    }
    end(cdc).await;
}

/// A different pattern per word: its index big-endian, then `0x5A`.
fn pattern(word: usize) -> [u8; 16] {
    let mut bytes = [0x5Au8; 16];
    bytes[..8].copy_from_slice(&(word as u64).to_be_bytes());
    bytes
}

/// `Ok(<hex>)` or `Err(<error>)`, for the `got` of a check.
struct Read<'a>(Result<&'a [u8; 16], &'a FlashError>);

impl fmt::Display for Read<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Ok(word) => write!(f, "Ok({})", Hex(word)),
            Err(error) => write!(f, "Err({error:?})"),
        }
    }
}

/// `Ok(blank)`, `Ok(data)` or `Err(<error>)` for four raw words.
struct Words<'a>(Result<&'a [u32; 4], &'a FlashError>);

impl fmt::Display for Words<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Ok(words) if *words == BLANK_WORDS => f.write_str("Ok(blank)"),
            Ok(_) => f.write_str("Ok(data)"),
            Err(error) => write!(f, "Err({error:?})"),
        }
    }
}

const BLANK_WORDS: [u32; 4] = [u32::MAX; 4];
const CHECKS: usize = 8;

/// One check: `PASS name`, or `FAIL name got want`. The watchdog is kicked per check.
async fn verdict(
    cdc: &mut bsp_u585::CdcAcm,
    text: &mut Text,
    note: &Text,
    passed: &mut usize,
    name: &str,
    ok: bool,
    want: &str,
) {
    bsp_u585::iwdg_task::iwdg_refresh();
    if ok {
        *passed += 1;
        line!(cdc, text, "PASS {name}");
    } else {
        line!(cdc, text, "FAIL {name} got={} want={want}", note.as_str());
    }
}

/// `TEST`: refuses unless the region is blank; eight checks, then the verdict.
async fn test(cdc: &mut bsp_u585::CdcAcm, state: &mut State) {
    let (mut text, mut note) = (Text::new(), Text::new());
    let State { region, backup, trng, .. } = state;
    let Some(region) = region.as_mut() else {
        line!(cdc, text, "region=none");
        end(cdc).await;
        return;
    };
    let (nonblank, unreadable) = scan(region);
    if nonblank != 0 || unreadable != 0 {
        line!(cdc, text, "region is not blank");
        end(cdc).await;
        return;
    }
    let mut passed = 0usize;

    // 1. The first and last word of pages and of the banks; the physical addresses hold the patterns.
    const WRITTEN: [usize; 6] = [0, 511, 512, 16_383, 16_384, 32_767];
    const LEFT_BLANK: [usize; 6] = [1, 510, 513, 16_382, 16_385, 32_766];
    let mut ok = true;
    note.clear();
    for &word in &WRITTEN {
        let address = REGION_BASE + word * WORD;
        let read = region.program_word(word, pattern(word)).and_then(|()| region.read_word(word));
        let physical = region.read_guarded(address, address ^ PAGE).map(solo_chip::map::word_bytes);
        if read != Ok(pattern(word)) || physical != Ok(pattern(word)) {
            ok = false;
            let _ = write!(note, " word {word}: {} physical {}", Read(read.as_ref()), Read(physical.as_ref()));
        }
    }
    for &word in &LEFT_BLANK {
        let read = region.read_word(word);
        if read != Ok(BLANK) {
            ok = false;
            let _ = write!(note, " blank {word}: {}", Read(read.as_ref()));
        }
    }
    verdict(cdc, &mut text, &note, &mut passed, "1 program read back", ok, "six words hold their patterns, six stay blank").await;

    // 2. Programming a word again is `NotErased`; nothing changes.
    let again = region.program_word(0, pattern(0));
    let content = region.read_word(0);
    note.clear();
    let _ = write!(note, "{again:?} {}", Read(content.as_ref()));
    let ok = again == Err(FlashError::NotErased) && content == Ok(pattern(0));
    verdict(cdc, &mut text, &note, &mut passed, "2 program again", ok, "Err(NotErased), word 0 unchanged").await;

    // 3. Word 32768 and page 64 are outside: exactly `WriteFault`, and 0x0814_0000 is as before.
    // The page and its companion's are made non-cacheable too, so the comparison comes from the array.
    let covered = region.uncache(0x0814_0000, 0x0814_4000);
    let before = region.read_guarded(0x0814_0000, 0x0814_2000);
    let program = region.program_word(32_768, pattern(32_768));
    let erase = region.erase_page(64);
    let after = region.read_guarded(0x0814_0000, 0x0814_2000);
    note.clear();
    let _ = write!(note, "{program:?} {erase:?} before={} after={} covered={covered}", Words(before.as_ref()), Words(after.as_ref()));
    let ok = covered && before.is_ok() && before == after && program == Err(FlashError::WriteFault) && erase == Err(FlashError::WriteFault);
    verdict(cdc, &mut text, &note, &mut passed, "3 outside the region", ok, "Err(WriteFault) twice, 0x08140000 unchanged").await;

    // 4. The pages used are erased: the whole region reads blank.
    note.clear();
    let mut ok = true;
    for page in [0usize, 1, 31, 32, 63] {
        if let Err(error) = region.erase_page(page) {
            ok = false;
            let _ = write!(note, " page {page}: {error:?}");
        }
    }
    let (nonblank, unreadable) = scan(region);
    if nonblank != 0 || unreadable != 0 {
        ok = false;
        let _ = write!(note, " nonblank={nonblank} unreadable={unreadable}");
    }
    verdict(cdc, &mut text, &note, &mut passed, "4 erase the pages used", ok, "the whole region blank").await;

    // 5. The chip's own ECC test words, with one MPU region over both (RM0456 7.3.2).
    let covered = region.uncache(0x0BFA_1F00, 0x0BFA_2000);
    let word0 = REGION_BASE;
    let word1 = REGION_BASE + WORD;
    let twice = region.read_guarded(TWO_BIT, word0);
    let eccr_two = region.last_eccr();
    let good = region.read_guarded(word1, word0);
    let again = region.read_guarded(TWO_BIT, word0);
    let directly = region.read_guarded(TWO_BIT, word0);
    let twice_more = region.read_guarded(TWO_BIT, word0);
    let one = region.read_guarded(ONE_BIT, word0);
    let eccr_one = region.last_eccr();
    let flags = FLASH.eccr().read().0;
    let with_one = region.read_guarded(word1, ONE_BIT);
    let with_two = region.read_guarded(word1 + WORD, TWO_BIT);
    // A failure prints the raw ECCR as the two-bit and the one-bit read found it, and what they left.
    note.clear();
    let _ = write!(
        note,
        "eccr two=0x{eccr_two:08x} one=0x{eccr_one:08x} after=0x{flags:08x} twice={} good={} again={} directly={} twice_more={} one={} with_one={} with_two={} covered={covered}",
        Words(twice.as_ref()),
        Words(good.as_ref()),
        Words(again.as_ref()),
        Words(directly.as_ref()),
        Words(twice_more.as_ref()),
        Words(one.as_ref()),
        Words(with_one.as_ref()),
        Words(with_two.as_ref()),
    );
    let ok = covered
        && [twice, again, directly, twice_more] == [Err(FlashError::EccNmi); 4]
        && good == Ok(BLANK_WORDS)
        && one.is_ok()
        && flags & 0xC000_0000 == 0
        && with_one == Ok(BLANK_WORDS)
        && with_two == Ok(BLANK_WORDS);
    verdict(cdc, &mut text, &note, &mut passed, "5 ECC test words", ok, "EccNmi four times, the rest reads, ECCC and ECCD clear").await;

    // 6. Three bumps of exactly one; three patterns written, read back, then the values from before.
    note.clear();
    let ok = match backup.as_mut() {
        Some((counter, registers)) => {
            let before = [
                registers.get(Register::Next),
                registers.get(Register::Last),
                registers.get(Register::Segments),
                registers.get(Register::Cuts),
            ];
            let c0 = counter.read();
            let c1 = counter.bump();
            let c2 = counter.bump();
            let c3 = counter.bump();
            let mut kept = true;
            for wrote in [
                [0x5555_5555; 4],
                [0xAAAA_AAAA; 4],
                [0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444],
            ] {
                let [next, last, segments, cuts] = wrote;
                registers.set(Register::Next, next);
                registers.set(Register::Last, last);
                registers.set(Register::Segments, segments);
                registers.set(Register::Cuts, cuts);
                let read = [
                    registers.get(Register::Next),
                    registers.get(Register::Last),
                    registers.get(Register::Segments),
                    registers.get(Register::Cuts),
                ];
                if read != wrote {
                    kept = false;
                    let _ = write!(note, "wrote={wrote:08x?} read={read:08x?} ");
                }
            }
            let [next, last, segments, cuts] = before;
            registers.set(Register::Next, next);
            registers.set(Register::Last, last);
            registers.set(Register::Segments, segments);
            registers.set(Register::Cuts, cuts);
            let restored = [
                registers.get(Register::Next),
                registers.get(Register::Last),
                registers.get(Register::Segments),
                registers.get(Register::Cuts),
            ];
            let _ = write!(note, "{c0} {c1} {c2} {c3} restored={restored:08x?}");
            c0.checked_add(1) == Some(c1)
                && c1.checked_add(1) == Some(c2)
                && c2.checked_add(1) == Some(c3)
                && kept
                && restored == before
        }
        None => {
            let _ = write!(note, "no backup domain");
            false
        }
    };
    verdict(cdc, &mut text, &note, &mut passed, "6 counter and registers", ok, "three bumps of one, patterns read back, values restored").await;

    // 7. Two random draws: both `Some`, different.
    let first = trng.random32();
    let second = trng.random32();
    note.clear();
    let _ = write!(note, "{} {}", first.is_some(), second.is_some());
    let ok = matches!((first, second), (Some(x), Some(y)) if x != y);
    verdict(cdc, &mut text, &note, &mut passed, "7 random draws", ok, "two different draws").await;

    // 8. With the instruction cache on: every read shows the new content (the MPU region's purpose).
    const WORD8: usize = 600;
    let was = region.read_word(WORD8);
    let programmed = region.program_word(WORD8, pattern(WORD8));
    let now = region.read_word(WORD8);
    let erased = region.erase_page(1);
    let again = region.read_word(WORD8);
    let cache_on = ICACHE.cr().read().en();
    note.clear();
    let _ = write!(note, "icache={cache_on} was={} {programmed:?} now={} {erased:?} again={}", Read(was.as_ref()), Read(now.as_ref()), Read(again.as_ref()));
    let ok = cache_on && was == Ok(BLANK) && programmed.is_ok() && now == Ok(pattern(WORD8)) && erased.is_ok() && again == Ok(BLANK);
    verdict(cdc, &mut text, &note, &mut passed, "8 reads with the instruction cache on", ok, "blank, pattern, blank").await;

    if passed == CHECKS {
        line!(cdc, text, "TEST PASS {passed}");
    } else {
        line!(cdc, text, "TEST FAIL passed={passed} of {CHECKS}");
    }
    end(cdc).await;
}

/// `CLEAN`: erases all 64 pages (the watchdog is kicked between pages), resets the backup
/// domain, configures nothing, answers and resets. This image's one `BDRST`.
async fn clean(cdc: &mut bsp_u585::CdcAcm, state: &mut State) {
    let mut text = Text::new();
    let mut failed = None;
    if let Some(region) = state.region.as_mut() {
        for page in 0..solo_chip::map::PAGE_COUNT {
            if let Err(error) = region.erase_page(page) {
                failed = Some((page, error));
            }
            bsp_u585::iwdg_task::iwdg_refresh();
        }
    } else {
        failed = Some((0, FlashError::WriteFault));
    }
    // The one place the backup domain is reset (RCC_BDCR.BDRST).
    RCC.bdcr().modify(|w| w.set_bdrst(true));
    RCC.bdcr().modify(|w| w.set_bdrst(false));
    // A write without access to the domain is ignored: the RTC's clock choice (RTCEN, RTCSEL) tells.
    let domain = if RCC.bdcr().read().0 & 0x8300 == 0 { "reset" } else { "NOT reset" };
    match failed {
        None => line!(cdc, text, "CLEAN erased {} pages, backup domain {domain}", solo_chip::map::PAGE_COUNT),
        Some((page, error)) => line!(cdc, text, "CLEAN erase page {page} failed: {error:?}, backup domain {domain}"),
    }
    end(cdc).await;
    SCB::sys_reset();
}
