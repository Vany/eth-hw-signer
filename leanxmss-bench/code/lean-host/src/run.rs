//! The order of a run: key and tree ready, port open, RESET, INFO, ERASE; the refusals (a), `n` signatures (c), three
//! restarts with a first signature each (d), INFO again (e). Every signature is checked against upstream.
use crate::key::Key;
use crate::port::{Port, Reply, status_name};
use crate::report::{Report, Sample, Transcript};
use crate::search;
use lean_core::proto::{BEGIN, ERASE, FINISH, INFO};
use lean_core::{BeginCycles, FinishCycles, MESSAGE_LEN, Node, Refusal, SIG_LEN};
use lean_xmss::internals::{Digest, PublicParam};
use std::path::PathBuf;
use std::time::Instant;

pub struct Opts {
    pub key_dir: PathBuf,
    /// A device file, or `loopback`.
    pub port: String,
    /// The build id the board's INFO must print.
    pub build: String,
    /// What the report and the transcript call the board, in place of its serial.
    pub board: String,
    pub n: u32,
    pub out: PathBuf,
}

/// The scratch range holds 564 records and a run writes 3 n + 12, 2 more for a burnt leaf. At least 2: the clock check
/// needs two signatures.
const N_MAX: u32 = 180;

const USAGE: &str = "usage: lean-host run --key <dir with tree.cache> --port <dev|loopback> --build <id> \
                     [--board board-1] [--n 64, 2 to 180] --out <dir, new for each run>\n  --port loopback runs the same code over an in-process Signer; \
                     its build id is `loopback`";

impl Opts {
    pub fn parse(args: impl Iterator<Item = String>) -> std::result::Result<Self, String> {
        let (mut key_dir, mut port, mut build, mut n, mut out) = (None, None, None, 64u32, None);
        let mut board = "board-1".to_string();
        let mut args = args.peekable();
        let first = args.next().ok_or(USAGE.to_string())?;
        if first != "run" {
            return Err(USAGE.to_string());
        }
        while let Some(flag) = args.next() {
            let value = args.next().filter(|v| !v.starts_with("--")).ok_or(USAGE.to_string())?;
            match flag.as_str() {
                "--key" => key_dir = Some(PathBuf::from(value)),
                "--port" => port = Some(value),
                "--build" => build = Some(value),
                "--board" if !value.contains(char::is_whitespace) => board = value,
                "--n" => n = value.parse().ok().filter(|n| (2..=N_MAX).contains(n)).ok_or(USAGE.to_string())?,
                "--out" => out = Some(PathBuf::from(value)),
                _ => return Err(USAGE.to_string()),
            }
        }
        Ok(Self {
            key_dir: key_dir.ok_or(USAGE.to_string())?,
            port: port.ok_or(USAGE.to_string())?,
            build: build.ok_or(USAGE.to_string())?,
            board,
            n,
            out: out.ok_or(USAGE.to_string())?,
        })
    }
}

/// The value of the INFO line whose key is `key` (case, `_`, `-` and blanks aside); for `build`, the first line whose
/// key says `build`.
fn info_value(info: &str, key: &str) -> Option<String> {
    let norm = |k: &str| k.trim().to_ascii_lowercase().replace(['_', '-'], "");
    info.lines().find_map(|line| {
        let (k, v) = line.split_once('=')?;
        let k = norm(k);
        let hit = if key == "build" { k.contains("build") } else { k == norm(key) };
        hit.then(|| v.trim().to_string())
    })
}

/// The BEGIN request: `e u32 | M 40 | leaf hash 20 | path 640`.
fn begin_payload(e: u32, m: &[u8; MESSAGE_LEN], leaf_hash: &Node, path: &[Node; 32]) -> Vec<u8> {
    let mut payload = e.to_be_bytes().to_vec();
    payload.extend_from_slice(m);
    payload.extend_from_slice(leaf_hash);
    for node in path {
        payload.extend_from_slice(node);
    }
    payload
}

/// The FINISH request: `e u32 | M 40 | c 3 bytes`.
fn finish_payload(e: u32, m: &[u8; MESSAGE_LEN], c: u32) -> Vec<u8> {
    let mut payload = e.to_be_bytes().to_vec();
    payload.extend_from_slice(m);
    payload.extend_from_slice(&c.to_be_bytes()[1..]);
    payload
}

type Result<T> = std::result::Result<T, String>;

/// A run in progress: the port, the key, the two files.
struct Run<'a> {
    port: Box<dyn Port>,
    key: Key,
    pp: PublicParam,
    root: Digest,
    transcript: Transcript,
    report: &'a mut Report,
    hz: u64,
}

/// One signature to make: message `k` at leaf `2^20 + k`, and what upstream gives for it.
struct Job {
    e: u32,
    m: lean_core::Message,
    expected: crate::key::Expected,
}

struct Begun {
    job: Job,
    r0: lean_xmss::Randomizer,
    begin: BeginCycles,
    board_ms: u32,
    template: [u8; lean_xmss::internals::DIGEST_INPUT_LEN],
    sent: Instant,
    at: Instant,
}

struct Searched {
    c: u32,
    trials: usize,
    ms: f64,
}

struct Made {
    sample: Sample,
}

impl Run<'_> {
    /// Upstream's signature, leaf hash and path, before any clock starts (the tree is ready).
    fn job(&self, k: u32) -> Job {
        let (e, m) = (search::leaf(k), search::message(k));
        Job { e, m, expected: self.key.expected(e, &m) }
    }
}

fn request(port: &mut dyn Port, cmd: u8, payload: &[u8]) -> Result<Reply> {
    port.request(cmd, payload).map_err(|e| e.to_string())
}

/// Sends BEGIN for `job` with `path` and takes the board's R0.
fn begin(run: &mut Run, job: Job, path: &[Node; 32]) -> Result<Begun> {
    let sent = Instant::now();
    let payload = begin_payload(job.e, &job.m, &job.expected.leaf_hash, path);
    let reply = request(&mut *run.port, BEGIN, &payload)?;
    let at = Instant::now();
    let (r0, cycles, board_ms) = begin_reply(&reply)?;
    let template = search::template(&run.pp, &run.root, job.e, &job.m);
    Ok(Begun { job, r0, begin: cycles, board_ms, template, sent, at })
}

impl Begun {
    /// The host's search, timed. `None`: the leaf is burnt.
    fn search(&self) -> Option<Searched> {
        let started = Instant::now();
        search::least_c(&self.template, &self.r0).map(|(c, trials)| Searched {
            c, trials, ms: started.elapsed().as_secs_f64() * 1000.0,
        })
    }
}

/// Sends FINISH, writes the transcript line from the raw reply, then checks it.
fn finish(run: &mut Run, b: Begun, s: Searched) -> Result<Made> {
    let reply = request(&mut *run.port, FINISH, &finish_payload(b.job.e, &b.job.m, s.c))?;
    let wall_ms = b.sent.elapsed().as_secs_f64() * 1000.0;
    let (signature, finish) = finish_reply(&reply)?;
    let e = b.job.e;
    // From the raw reply: the leaf as the board wrote it into the signature, before anything is compared.
    let leaf = u32::from_be_bytes(signature[..4].try_into().unwrap());
    run.transcript.sig(leaf, &b.job.m, &signature).map_err(|err| err.to_string())?;
    if signature != b.job.expected.signature {
        return Err(format!("leaf {e}: the board's signature differs from upstream's"));
    }
    if !run.key.verifies(&signature, &b.job.m) {
        return Err(format!("leaf {e}: the signature does not verify"));
    }
    let mut flipped = signature;
    flipped[4] ^= 1;
    if run.key.verifies(&flipped, &b.job.m) {
        return Err(format!("leaf {e}: a copy with one flipped bit verifies"));
    }
    let sample = Sample {
        begin: b.begin, finish, search_ms: s.ms, wall_ms, trials: s.trials, board_ms: b.board_ms, at: b.at,
    };
    Ok(Made { sample })
}

/// One signature. `None`: the leaf is burnt.
fn sign_one(run: &mut Run, job: Job) -> Result<Option<Made>> {
    let path = job.expected.path;
    let begun = begin(run, job, &path)?;
    match begun.search() {
        Some(searched) => finish(run, begun, searched).map(Some),
        None => Ok(None),
    }
}

fn u32s(bytes: &[u8]) -> Result<Vec<u32>> {
    if bytes.len() % 4 != 0 {
        return Err(format!("a reply payload of {} bytes, not a whole number of u32", bytes.len()));
    }
    Ok(bytes.chunks_exact(4).map(|w| u32::from_be_bytes(w.try_into().unwrap())).collect())
}

/// BEGIN's reply: `R0 20 | climb, commit1, r0, commit2, total | ms since the clock started`.
fn begin_reply(reply: &Reply) -> Result<(lean_xmss::Randomizer, BeginCycles, u32)> {
    if reply.status != 0 {
        return Err(format!("BEGIN refused: {}", status_name(reply.status)));
    }
    let payload = &reply.payload;
    if payload.len() != 44 {
        return Err(format!("BEGIN's reply is {} bytes, not 44", payload.len()));
    }
    let words = u32s(&payload[20..])?;
    let cycles = BeginCycles { climb: words[0], commit1: words[1], r0: words[2], commit2: words[3], total: words[4] };
    Ok((payload[..20].try_into().unwrap(), cycles, words[5]))
}

/// FINISH's reply: `signature 2264 | check, commit3, recheck, starts, steps, selfcheck, total`.
fn finish_reply(reply: &Reply) -> Result<([u8; SIG_LEN], FinishCycles)> {
    if reply.status != 0 {
        return Err(format!("FINISH refused: {}", status_name(reply.status)));
    }
    let payload = &reply.payload;
    if payload.len() != SIG_LEN + 28 {
        return Err(format!("FINISH's reply is {} bytes, not {}", payload.len(), SIG_LEN + 28));
    }
    let words = u32s(&payload[SIG_LEN..])?;
    let cycles = FinishCycles {
        check: words[0], commit3: words[1], recheck: words[2], starts: words[3], steps: words[4],
        selfcheck: words[5], total: words[6],
    };
    Ok((payload[..SIG_LEN].try_into().unwrap(), cycles))
}

/// Asks and expects a refusal.
fn expect_refusal(port: &mut dyn Port, cmd: u8, payload: &[u8], refusal: Refusal) -> Result<()> {
    let reply = port.request(cmd, payload).map_err(|e| e.to_string())?;
    if reply.status != refusal as u8 {
        return Err(format!("{} answered {}, expected {}", cmd_name(cmd), status_name(reply.status), status_name(refusal as u8)));
    }
    Ok(())
}

fn cmd_name(cmd: u8) -> &'static str {
    match cmd {
        INFO => "INFO", ERASE => "ERASE", BEGIN => "BEGIN", FINISH => "FINISH", _ => "RESET",
    }
}

/// (a) The refusals on the live board, `k = 0`: a wrong path, FINISH without BEGIN, a wrong message, a counter whose
/// digits don't sum; then the right one succeeds.
fn phase_a(run: &mut Run) -> Result<Vec<Sample>> {
    let job = run.job(0);
    let (e, m) = (job.e, job.m);
    let mut path = job.expected.path;
    path[31][19] ^= 1;
    run.report.line("(a) the refusals at k = 0, then the signature:");
    let payload = begin_payload(e, &m, &job.expected.leaf_hash, &path);
    expect_refusal(&mut *run.port, BEGIN, &payload, Refusal::WrongPath)?;
    run.report.line("  BEGIN with a wrong path: refused WrongPath (2)");
    let payload = finish_payload(e, &m, 0);
    expect_refusal(&mut *run.port, FINISH, &payload, Refusal::NoOpenEntry)?;
    run.report.line("  FINISH without BEGIN: refused NoOpenEntry (3)");
    let path = job.expected.path;
    let begun = begin(run, job, &path)?;
    let searched = begun.search().ok_or_else(|| format!("leaf {e} is burnt"))?;
    let mut wrong_m = m;
    wrong_m[39] ^= 1;
    let payload = finish_payload(e, &wrong_m, searched.c);
    expect_refusal(&mut *run.port, FINISH, &payload, Refusal::WrongMessage)?;
    run.report.line("  FINISH with another message: refused WrongMessage (4), the entry stays open");
    let bad = search::non_codeword(&begun.template, &begun.r0, searched.c)
        .ok_or_else(|| format!("leaf {e}: no counter near {} whose digits don't sum", searched.c))?;
    let payload = finish_payload(e, &m, bad);
    expect_refusal(&mut *run.port, FINISH, &payload, Refusal::NotCodeword)?;
    run.report.line(format!("  FINISH with c = {bad}, whose digits don't sum: refused NotCodeword (6)"));
    let made = finish(run, begun, searched)?;
    run.report.line("  then the right one succeeded: its signature equals upstream's, verifies, a flipped bit does not");
    Ok(vec![made.sample])
}

/// (c) `n` signatures in a row, `k = 1 .. n`; a leaf without a counter is burnt and counted.
fn phase_c(run: &mut Run, n: u32) -> Result<(Vec<Sample>, u32)> {
    const MAX_BURNT: u32 = 16;
    let (mut samples, mut burnt, mut k) = (Vec::new(), 0, 1);
    while samples.len() < n as usize {
        let job = run.job(k);
        match sign_one(run, job)? {
            Some(made) => samples.push(made.sample),
            None => burnt += 1,
        }
        k += 1;
        if burnt > MAX_BURNT {
            return Err(format!("{burnt} leaves burnt: something is wrong, not chance"));
        }
    }
    Ok((samples, burnt))
}

struct Restart {
    sample: Sample,
    /// From RESET to a verified signature.
    wall_ms: f64,
}

/// (d) Three times RESET, then the first signature with nothing before it.
fn phase_d(run: &mut Run) -> Result<Vec<Restart>> {
    let mut restarts = Vec::new();
    for _ in 0..3 {
        let job = run.job(0);
        let reset_at = Instant::now();
        run.port.reset().map_err(|e| format!("RESET: {e}"))?;
        let made = sign_one(run, job)?.ok_or_else(|| "leaf 2^20 is burnt".to_string())?;
        restarts.push(Restart { sample: made.sample, wall_ms: reset_at.elapsed().as_secs_f64() * 1000.0 });
    }
    Ok(restarts)
}

/// Opens the port: the device file, or the loopback.
fn open_port(name: &str) -> Result<Box<dyn Port>> {
    if name == "loopback" {
        return Ok(Box::new(crate::port::Loopback::new()));
    }
    crate::port::Serial::open(name).map(|p| Box::new(p) as Box<dyn Port>).map_err(|e| format!("the port: {e}"))
}

/// The board's ms at BEGIN over (c) against the host's clock over the same signatures: the ratio.
fn clock_ratio(c: &[Sample]) -> Option<f64> {
    let (first, last) = (c.first()?, c.last()?);
    let board = f64::from(last.board_ms.wrapping_sub(first.board_ms));
    let host = last.at.duration_since(first.at).as_secs_f64() * 1000.0;
    (host > 0.0).then(|| board / host)
}

/// 0: every signature checked; 1: a failure (the report says which). The report is written either way, except when
/// `--out` already holds a run or cannot be made.
pub fn run(opts: &Opts) -> i32 {
    run_on(opts, open_port)
}

fn run_on(opts: &Opts, open: fn(&str) -> Result<Box<dyn Port>>) -> i32 {
    // Before anything is written: the report beside that transcript stays as it is.
    if opts.out.join("transcript.txt").exists() {
        eprintln!("lean-host: {} holds another run: name a new directory", opts.out.display());
        return 1;
    }
    if let Err(e) = std::fs::create_dir_all(&opts.out) {
        eprintln!("lean-host: {}: {e}", opts.out.display());
        return 1;
    }
    let mut report = Report::default();
    let outcome = drive(opts, open, &mut report);
    let code = match &outcome {
        Ok(()) => 0,
        Err(why) => {
            eprintln!("lean-host: {why}");
            1
        }
    };
    not_in_these_numbers(&mut report);
    if let Err(why) = &outcome {
        report.line(format!("FAILED: {why}"));
    }
    let path = opts.out.join("report.txt");
    if let Err(e) = std::fs::write(&path, report.text()) {
        eprintln!("lean-host: {}: {e}", path.display());
        return 1;
    }
    code
}

fn drive(opts: &Opts, open: fn(&str) -> Result<Box<dyn Port>>, report: &mut Report) -> Result<()> {
    let loopback = opts.port == "loopback";
    report.loopback = loopback;
    let key = Key::load(&opts.key_dir)?;
    let (pp, root) = (*lean_xmss::internals::pk_public_param(&key.pk), *lean_xmss::internals::pk_root(&key.pk));
    let mut port = open(&opts.port)?;
    // (0) RESET: the board starts again at leaf 2^20; then INFO and ERASE.
    port.reset().map_err(|e| format!("RESET: {e}"))?;
    let info = request(&mut *port, INFO, &[])?;
    if info.status != 0 {
        return Err(format!("INFO refused: {}", status_name(info.status)));
    }
    let info = String::from_utf8(info.payload).map_err(|_| "INFO's text is not UTF-8".to_string())?;
    let serial = info_value(&info, "serial").ok_or("INFO prints no serial= line")?;
    if !loopback {
        report.alias = Some((serial, opts.board.clone()));
    }
    let build = info_value(&info, "build").ok_or("INFO prints no build line")?;
    if !build.trim().eq_ignore_ascii_case(opts.build.trim()) {
        return Err(format!("the board's build id is {build}, not --build {}", opts.build.trim()));
    }
    if build.ends_with("-dirty") {
        return Err(format!("the board's build {build} holds changes that are in no commit"));
    }
    let hz = info_value(&info, "sysclk hz")
        .and_then(|v| v.split_whitespace().next().and_then(|t| t.parse::<u64>().ok()))
        .filter(|hz| *hz > 0)
        .ok_or("INFO prints no SYSCLK hz= line")?;
    let source = if loopback { "loopback".to_string() } else { format!("device {} {build}", opts.board) };
    let transcript = Transcript::create(&opts.out.join("transcript.txt"), &source)
        .map_err(|e| format!("{}: {e}", opts.out.join("transcript.txt").display()))?;
    let mut run = Run { port, key, pp, root, transcript, report, hz };
    setup(&mut run, &info, &build, opts)?;
    let a = phase_a(&mut run)?;
    run.report.phase("(a), whole signature and usb include the two refused FINISHes", &a, run.hz);
    let (c, burnt) = phase_c(&mut run, opts.n)?;
    run.report.line(format!("(c): {} signatures in a row, k = 1 .. {}", opts.n, opts.n + burnt));
    run.report.phase("(c)", &c, run.hz);
    run.report.line("(d): 3 times RESET, then the first signature with nothing before it");
    let d = phase_d(&mut run)?;
    let restarts = d.iter().map(|r| (r.sample.clone(), r.wall_ms)).collect::<Vec<_>>();
    run.report.phase("(d)", &d.into_iter().map(|r| r.sample).collect::<Vec<_>>(), run.hz);
    // (e) INFO again.
    let info_after = request(&mut *run.port, INFO, &[])?;
    if info_after.status != 0 {
        return Err(format!("INFO refused: {}", status_name(info_after.status)));
    }
    let after = String::from_utf8(info_after.payload).map_err(|_| "INFO's text is not UTF-8".to_string())?;
    let ratio = clock_ratio(&c);
    drop(run);
    summarize(
        report,
        &Summary { hz, loopback, n: opts.n, burnt, c: &c, restarts: &restarts, ratio, info_after: &after },
    )
}

/// The header, INFO before, and ERASE (shown apart: not in the signing time).
fn setup(run: &mut Run, info: &str, build: &str, opts: &Opts) -> Result<()> {
    let erase = request(&mut *run.port, ERASE, &[])?;
    if erase.status != 0 || erase.payload.len() != 6 {
        return Err(format!("ERASE: {}", status_name(erase.status)));
    }
    let (cycles, pages) = (u32::from_be_bytes(erase.payload[..4].try_into().unwrap()), u16::from_be_bytes(erase.payload[4..].try_into().unwrap()));
    let r = &mut run.report;
    r.line("a leanXMSS signature on the STM32U585, the host searching the randomizer");
    r.line(format!("port: {}   board: {}   build: {build}   n: {}", opts.port, opts.board, opts.n));
    let hz_from = if opts.port == "loopback" { "nominal, loopback" } else { "from INFO" };
    r.line(format!("cycles to ms at SYSCLK hz={} ({hz_from})", run.hz));
    r.line(format!("ERASE before the run: {cycles} cycles = {} ms, {pages} pages (shown apart: no page erase is in the signing time)", crate::report::ms(cycles, run.hz)));
    r.line("INFO before:");
    for line in info.lines() {
        r.line(format!("  {line}"));
    }
    Ok(())
}

/// Keccak-f per signature on the board, from the formulas: the climb hashes 32, R0 is computed twice, the digest once,
/// the recheck digest and `P` once each, the chain starts take 12 SHAKE256 blocks, the steps are 160, the self-check
/// 80 chain steps and 13 for the leaf: 302 in all.
const KECCAK_F_BEGIN: u32 = 32 + 2;
const KECCAK_F_FINISH: u32 = 1 + 2 + 12 + 160 + 80 + 13;
const _: () = assert!(KECCAK_F_BEGIN + KECCAK_F_FINISH == 302);

/// How many signatures fit in 12 s, and in 3 s (an assumed deadline), from the mean whole signature of (c): a row of
/// signatures takes the sum of their times, and the search's mean is well above its median.
fn rates(c: &[Sample]) -> Option<(f64, f64)> {
    let mean = c.iter().map(|s| s.wall_ms).sum::<f64>() / c.len() as f64;
    (mean > 0.0).then(|| (12_000.0 / mean, 3_000.0 / mean))
}

/// Everything after the three tables: the computed Keccak-f, the clock check, the rates, the restarts, INFO after,
/// and what is not in these numbers.
fn summarize(report: &mut Report, s: &Summary) -> Result<()> {
    let r = report;
    r.line(format!(
        "keccak-f per signature on the board (computed, not counted): begin {KECCAK_F_BEGIN} = climb 32 + R0 2; \
         finish {KECCAK_F_FINISH} = digest 1 + second digest and P 2 + starts 12 + steps 160 + self-check 80 + 13; \
         {} in all. The host search's calls stand under each table.",
        KECCAK_F_BEGIN + KECCAK_F_FINISH
    ));
    r.line(
        "every commit ends by emptying the instruction cache (its read-back needs that), so the phase after a commit \
         includes filling it again: a phase's time over its keccak-f count is above the cost of one keccak-f",
    );
    r.line(format!(
        "burnt leaves (no counter below 2^21) in (c): {} of {} tried",
        s.burnt, s.n + s.burnt
    ));
    let (first, last) = match (s.c.first(), s.c.last()) {
        (Some(first), Some(last)) => (first, last),
        _ => return Err("phase (c) made no signature".to_string()),
    };
    let host_ms = last.at.duration_since(first.at).as_secs_f64() * 1000.0;
    if s.loopback {
        r.line("clock check over (c): not checked");
    } else {
        let ratio = s.ratio.ok_or_else(|| "the host's clock did not advance over (c)".to_string())?;
        r.line(format!(
            "clock check over (c): the board's ms (BEGIN to BEGIN) / the host's ms = {ratio:.4}, over {host_ms:.0} ms"
        ));
        if (ratio - 1.0).abs() > 0.01 {
            return Err(format!("the board's clock is off by {:.2} %", (ratio - 1.0).abs() * 100.0));
        }
        if host_ms < 1000.0 {
            return Err(format!("phase (c) lasted only {host_ms:.0} ms: under 1 s"));
        }
    }
    r.line(format!("phase (c), first BEGIN to last BEGIN: {host_ms:.0} ms on the host's clock (with the host's own reference signing and checks between signatures)"));
    let (per_slot, within_3s) = rates(s.c).ok_or("phase (c) made no signature")?;
    r.line(format!("signatures in 12 s (one Ethereum slot) from the mean whole signature: {per_slot:.1}; within 3 s (3 s: assumed deadline): {within_3s:.1}"));
    r.line("  (one board, one after another, no rate cap)");
    for (i, (sample, wall_ms)) in s.restarts.iter().enumerate() {
        let board = crate::report::ms(sample.begin.total, s.hz) + crate::report::ms(sample.finish.total, s.hz);
        r.line(format!(
            "first after restart {}: the board's work in BEGIN + FINISH {board:.1} ms (commit #1 \
             includes the search for the append position); from board clock start, after the boot gate, to BEGIN {} ms \
             (USB start and the host's fixed 600 ms wait after opening the port); \
             wall from RESET to a verified signature: {wall_ms:.0} ms (includes the host finding the USB device \
             and that wait)",
            i + 1, sample.board_ms
        ));
    }
    r.line("INFO after:");
    for line in s.info_after.lines() {
        r.line(format!("  {line}"));
    }
    Ok(())
}

fn not_in_these_numbers(r: &mut Report) {
    r.line("Not in these numbers:");
    for item in [
        "seed compiled in and unsealed (no SAES)",
        "no hardware counter step",
        "no scan of the records at boot",
        "leaf counter in RAM",
        "no fault counter",
        "no page erase or compaction in the signing time (ERASE is shown apart)",
        "no rules on what may be signed",
        "no rate cap, no message parsing",
        "no defences against glitching",
        "no tree lookup on the host",
        "TrustZone off",
    ] {
        r.line(format!("  {item}"));
    }
}

struct Summary<'a> {
    hz: u64,
    loopback: bool,
    n: u32,
    burnt: u32,
    c: &'a [Sample],
    restarts: &'a [(Sample, f64)],
    ratio: Option<f64>,
    info_after: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::testdata;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn options_are_parsed() {
        let opts = Opts::parse(args(&["run", "--key", "k", "--port", "loopback", "--build", "ab12", "--n", "3", "--out", "o"]).into_iter());
        let opts = opts.unwrap();
        assert_eq!((opts.n, opts.port.as_str(), opts.build.as_str()), (3, "loopback", "ab12"));
        assert_eq!(opts.key_dir, PathBuf::from("k"));
        let defaults = Opts::parse(args(&["run", "--key", "k", "--port", "p", "--build", "b", "--out", "o"]).into_iter()).unwrap();
        assert_eq!((defaults.n, defaults.board.as_str()), (64, "board-1"));
        assert_eq!(Opts::parse(args(&["run", "--key", "k", "--port", "p", "--build", "b", "--board", "x", "--out", "o"]).into_iter()).unwrap().board, "x");
        for bad in [
            vec![], vec!["sign"], vec!["run"], vec!["run", "--key"],
            vec!["run", "--key", "k", "--port", "p", "--build", "b", "--n", "x", "--out", "o"],
            vec!["run", "--key", "k", "--port", "p", "--build", "b", "--n", "181", "--out", "o"],
            vec!["run", "--key", "k", "--port", "p", "--build", "b", "--n", "1", "--out", "o"],
            vec!["run", "--key", "k", "--port", "p", "--build", "b", "--out", "o", "--other", "1"],
        ] {
            let Err(usage) = Opts::parse(args(&bad).into_iter()) else { panic!("{bad:?}: parsed") };
            assert!(usage.contains("usage: lean-host run"), "{bad:?}: {usage}");
        }
        assert_eq!(USAGE.lines().next().unwrap().split("  ").count(), 1, "one line of usage: {USAGE}");
        assert!(USAGE.ends_with("its build id is `loopback`"), "{USAGE}");
    }

    #[test]
    fn info_values_are_found() {
        let info = "next_leaf=1048576\nserial=ABCDEF0123\nbuild=ab206d91d\nSYSCLK hz=160123456 (measured)\n";
        assert_eq!(info_value(info, "serial").as_deref(), Some("ABCDEF0123"));
        assert_eq!(info_value(info, "build").as_deref(), Some("ab206d91d"));
        assert_eq!(info_value(info, "sysclk hz").as_deref(), Some("160123456 (measured)"));
        assert_eq!(info_value(info, "missing"), None);
        assert_eq!(info_value("Build_Id = 9f\n", "build").as_deref(), Some("9f"));
        assert_eq!(info_value("nothing here", "build"), None);
    }

    fn sample(board_ms: u32, at: Instant) -> Sample {
        Sample {
            begin: BeginCycles::default(),
            finish: FinishCycles::default(),
            search_ms: 0.0,
            wall_ms: 100.0,
            trials: 64,
            board_ms,
            at,
        }
    }

    #[test]
    fn the_clock_ratio_is_board_over_host() {
        let start = Instant::now();
        let at = |s| start + std::time::Duration::from_secs(s);
        let mut c = [sample(2_000, at(0)), sample(3_000, at(1)), sample(12_100, at(10))];
        c[2].wall_ms = 400.0;
        assert_eq!(clock_ratio(&c), Some(1.01));
        assert_eq!(clock_ratio(&c[..1]), None);
        assert_eq!(clock_ratio(&[]), None);
        assert_eq!(rates(&c), Some((60.0, 15.0)), "from the mean, 200 ms");
        assert_eq!(rates(&[]), None);
    }

    #[test]
    fn a_device_run_with_a_wrong_or_short_clock_check_fails() {
        let start = Instant::now();
        let outcome = |board_ms: u32, host_ms: u64| {
            let c = [sample(0, start), sample(board_ms, start + std::time::Duration::from_millis(host_ms))];
            let mut report = Report::default();
            summarize(&mut report, &Summary {
                hz: 160_000_000, loopback: false, n: 2, burnt: 0, c: &c, restarts: &[], ratio: clock_ratio(&c), info_after: "",
            })
        };
        assert_eq!(outcome(10_050, 10_000), Ok(()));
        assert!(outcome(10_200, 10_000).unwrap_err().contains("off by 2.00 %"));
        assert!(outcome(9_800, 10_000).unwrap_err().contains("off by 2.00 %"));
        assert!(outcome(990, 990).unwrap_err().contains("under 1 s"));
    }

    #[test]
    fn replies_are_taken_apart() {
        let mut payload = vec![7u8; 20];
        payload.extend_from_slice(&(1u32..5).flat_map(u32::to_be_bytes).collect::<Vec<u8>>());
        payload.extend_from_slice(&0x0102_0304u32.to_be_bytes());
        payload.extend_from_slice(&0x0506_0708u32.to_be_bytes());
        let (r0, cycles, ms) = begin_reply(&Reply { status: 0, payload }).unwrap();
        assert_eq!(r0, [7u8; 20]);
        assert_eq!((cycles.climb, cycles.commit1, cycles.r0, cycles.commit2, cycles.total), (1, 2, 3, 4, 0x0102_0304));
        assert_eq!(ms, 0x0506_0708);
        let refused = begin_reply(&Reply { status: Refusal::WrongPath as u8, payload: vec![] }).unwrap_err();
        assert!(refused.contains("WrongPath"), "{refused}");
        assert!(begin_reply(&Reply { status: 0, payload: vec![0; 43] }).unwrap_err().contains("not 44"));
        let vector = &testdata::vectors()[1];
        let mut payload = vector.signature.to_vec();
        payload.push(0);
        let err = finish_reply(&Reply { status: 0, payload }).unwrap_err();
        assert!(err.contains("not 2292"), "{err}");
        let mut payload = vector.signature.to_vec();
        payload.extend_from_slice(&(1u32..8).flat_map(u32::to_be_bytes).collect::<Vec<u8>>());
        let (signature, cycles) = finish_reply(&Reply { status: 0, payload }).unwrap();
        assert_eq!(signature, vector.signature);
        let expected = FinishCycles { check: 1, commit3: 2, recheck: 3, starts: 4, steps: 5, selfcheck: 6, total: 7 };
        assert_eq!(cycles, expected);
        assert_eq!(finish_reply(&Reply { status: 9, payload: vec![] }).unwrap_err().contains("status 9"), true);
        assert_eq!(status_name(0), "ok");
        assert_eq!(status_name(6), "status 6 NotCodeword");
    }

    /// A board that answers wrongly: `lie` may change each reply before the host sees it.
    struct Liar {
        board: crate::port::Loopback,
        lie: fn(u8, &mut Reply),
    }

    impl Port for Liar {
        fn request(&mut self, cmd: u8, payload: &[u8]) -> std::result::Result<Reply, crate::port::Error> {
            let mut reply = self.board.request(cmd, payload)?;
            (self.lie)(cmd, &mut reply);
            Ok(reply)
        }

        fn reset(&mut self) -> std::result::Result<(), crate::port::Error> {
            self.board.reset()
        }
    }

    fn liar(lie: fn(u8, &mut Reply)) -> Result<Box<dyn Port>> {
        Ok(Box::new(Liar { board: crate::port::Loopback::new(), lie }))
    }

    /// A wrong signature, a refusal that didn't come and another build each end the run with exit 1; the transcript
    /// holds what the board sent, not what the host expected.
    #[test]
    fn a_board_that_answers_wrongly_fails_the_run() {
        let run_with = |name: &str, build: &str, open: fn(&str) -> Result<Box<dyn Port>>| {
            let out = testdata::scratch_dir(name);
            let opts = Opts {
                key_dir: testdata::key_dir(), port: "loopback".into(), build: build.into(), board: "board-1".into(), n: 1, out: out.clone(),
            };
            let code = run_on(&opts, open);
            let read = |file| std::fs::read_to_string(out.join(file)).unwrap_or_default();
            (code, read("report.txt"), read("transcript.txt"))
        };
        let (code, report, transcript) = run_with("liar-signature", "loopback", |_| {
            liar(|cmd, reply| if cmd == FINISH && reply.status == 0 { reply.payload[SIG_LEN - 1] ^= 1 })
        });
        assert!(code == 1 && report.contains("differs from upstream's"), "{code} {report}");
        let vector = &testdata::vectors()[0];
        let mut sent = vector.signature;
        sent[SIG_LEN - 1] ^= 1;
        let line = crate::report::sig_line(vector.leaf, &vector.message, &sent);
        assert_eq!(transcript, format!("SOURCE loopback\n{line}\n"));
        let (code, report, _) = run_with("liar-refusal", "loopback", |_| {
            liar(|cmd, reply| if cmd == BEGIN && reply.status != 0 { reply.status = 0 })
        });
        assert!(code == 1 && report.contains("expected status 2 WrongPath"), "{code} {report}");
        let dirty: fn(&str) -> Result<Box<dyn Port>> = |_| {
            liar(|cmd, reply| if cmd == INFO {
                let text = String::from_utf8(reply.payload.clone()).unwrap();
                reply.payload = text.replace("build=loopback", "build=1234567-dirty").into_bytes();
            })
        };
        let (code, report, _) = run_with("dirty-build", "1234567-dirty", dirty);
        assert!(code == 1 && report.contains("in no commit"), "{code} {report}");
        let (code, report, transcript) = run_with("other-build", "1234567", open_port);
        assert!(code == 1 && report.contains("build id is loopback") && transcript.is_empty(), "{code} {report}");
    }

    /// The whole order over the loopback: `--n 3` gives the 4 test signatures (a, c), then leaf 2^20 again three
    /// times (d).
    #[test]
    fn loopback_run_n3() {
        let out = testdata::scratch_dir("loopback-run");
        let opts = Opts {
            key_dir: testdata::key_dir(),
            port: "loopback".into(),
            build: "loopback".into(),
            board: "board-1".into(),
            n: 3,
            out: out.clone(),
        };
        let code = run(&opts);
        let report = std::fs::read_to_string(out.join("report.txt")).expect("a report");
        assert_eq!(code, 0, "{report}");
        let transcript = std::fs::read_to_string(out.join("transcript.txt")).expect("a transcript");
        let vectors = testdata::vectors();
        let line = |k: usize| crate::report::sig_line(vectors[k].leaf, &vectors[k].message, &vectors[k].signature);
        let mut expected = vec!["SOURCE loopback".to_string()];
        for k in [0, 1, 2, 3, 0, 0, 0] {
            expected.push(line(k));
        }
        assert_eq!(transcript, expected.join("\n") + "\n");
        // A second run into the same directory leaves both files as they are.
        assert_eq!(run(&opts), 1);
        assert_eq!(std::fs::read_to_string(out.join("report.txt")).unwrap(), report);
        assert_eq!(std::fs::read_to_string(out.join("transcript.txt")).unwrap(), transcript);
        assert!(report.lines().all(|l| l.starts_with("LOOPBACK, not a measurement | ")), "{report}");
        assert!(report.contains("clock check over (c): not checked\n"), "{report}");
        assert!(report.ends_with("LOOPBACK, not a measurement |   TrustZone off\n"), "{report}");
    }
}
