//! keccak-m33's assembly on a Cortex-M33 (QEMU mps2-an505): known answers, the portable path, upstream's leaves,
//! and what a hash leaves on the stack. Exit status 0 iff everything passed (semihosting exit); a failed check
//! panics, which prints `FAIL` and exits 1. Nothing here is timed.
#![no_std]
#![no_main]

#[path = "../../../lean-core/tests/common/whole.rs"]
mod whole;

use core::hint::black_box;
use cortex_m_rt::{entry, exception, ExceptionFrame};
use cortex_m_semihosting::{debug, hprintln};
use lean_core::{Message, Node, Platform, Refusal, Signer, B, PUBLIC_KEY, RECORD_LEN, SEED, SIG_LEN};
use lean_xmss::internals::{wots_leaf, FRAME};
use keccak_m33::{hash, hash_secret, kat, keccak_f, portable, shake256, th, Hasher, State};

/// xorshift64*: test input, nothing more.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn fill(&mut self, bytes: &mut [u8]) {
        bytes.iter_mut().for_each(|b| *b = self.next() as u8);
    }
}

/// The literals. The control flips one bit of what `keccak_f` of zero is expected to be.
fn known_answers() {
    let mut want = kat::F_ZERO;
    if cfg!(feature = "wrong-bit") {
        want[24] ^= 1 << 63;
    }
    let mut lanes = [0; 25];
    keccak_f(&mut lanes);
    assert!(lanes == want, "keccak_f of the zero state is not the literal");
    assert_eq!(kat::check(), Ok(()));
}

/// The assembly against the portable path, on this CPU: the permutation on many states, Keccak-256 at every length
/// to 300 (one-shot, in parts, streamed), SHAKE256 at every output length to 1600.
fn against_portable() {
    let mut rng = Rng(0x0123_4567_89AB_CDEF);
    for round in 0..1600 + 400 {
        let state: [u64; 25] = match round {
            bit @ 0..1600 => core::array::from_fn(|i| u64::from(i == bit / 64) << (bit % 64)),
            _ => core::array::from_fn(|_| rng.next()),
        };
        let (mut asm, mut plain) = (state, state);
        keccak_f(&mut asm);
        portable::keccak_f(&mut plain);
        assert!(asm == plain, "keccak_f, state {round}");
    }
    let mut data = [0; 300];
    rng.fill(&mut data);
    for n in 0..=data.len() {
        let (data, want) = (&data[..n], portable::hash(&data[..n]));
        assert!(hash(data) == want, "hash of {n} bytes");
        let (a, b) = data.split_at(n / 3);
        assert!(hash_secret(&[a, &[], b]) == want, "hash_secret of {n} bytes");
        let mut hasher = Hasher::new();
        data.chunks(37).for_each(|chunk| {
            hasher.update(chunk);
        });
        assert!(hasher.finalize() == want, "Hasher of {n} bytes");
        let (p, adrs): (&[u8; 20], &[u8; 22]) = (b"twenty bytes of P...", b"twenty-two of address.");
        assert!(th(p, adrs, data) == portable::th(p, adrs, data), "th of {n} bytes");
    }
    let (mut asm, mut plain) = ([0; 1600], [0; 1600]);
    for n in 0..=1600 {
        let input = &data[..[n % 140, 135, 136, 137, 74, 0][n % 6]];
        shake256(&[input], &mut asm[..n]);
        portable::shake256(&[input], &mut plain[..n]);
        assert!(asm[..n] == plain[..n], "shake256 to {n} bytes");
    }
}

/// A few leaves' whole signing computation against upstream's bytes (their digests, which lean-core's host test
/// ties to upstream `lean_xmss`).
fn leaves() {
    for (e, expected) in whole::LEAVES.into_iter().zip(whole::EXPECTED) {
        let mut hasher = Hasher::new();
        whole::ours(e, &mut |part| {
            hasher.update(part);
        });
        assert!(whole::is(&hasher.finalize(), expected), "leaf {e} is not upstream's");
    }
}

// The stack, painted to see how deep a call goes and what it leaves.
const PAINT: u32 = 0xC0DE_5EED;

extern "C" {
    static _stack_end: u32;
}

/// The caller's stack pointer.
#[inline(always)]
fn sp() -> usize {
    cortex_m::register::msp::read() as usize
}

/// Paints the 16 KiB under `top`, the caller's stack pointer, up to this function's own frame, and returns the
/// range: all the stack a call from the caller can touch.
#[inline(never)]
fn paint(top: usize) -> (usize, usize) {
    let bottom = top - LOOK;
    assert!(bottom > (&raw const _stack_end) as usize);
    for at in (bottom..sp()).step_by(4) {
        // SAFETY: unused stack, below every live frame.
        unsafe { core::ptr::write_volatile(at as *mut u32, PAINT) };
    }
    (bottom, top)
}

const LOOK: usize = 16384;
static mut SNAPSHOT: [u32; LOOK / 4] = [0; LOOK / 4];

/// Copies the painted range away, and returns where the copy lies. Inlined and without a call, right after the
/// code under test: whatever runs next (a print, the search itself) uses the same stack, and would overwrite what
/// is looked for or leave a needle of its own there.
#[inline(always)]
fn snapshot((bottom, _): (usize, usize)) -> (usize, usize) {
    let to = &raw mut SNAPSHOT as *mut u32;
    let mut k = 0;
    while k < LOOK / 4 {
        // SAFETY: inside the stack region, and inside `SNAPSHOT`, which nothing else writes.
        unsafe { core::ptr::write_volatile(to.add(k), core::ptr::read_volatile((bottom as *const u32).add(k))) };
        k += 1;
    }
    (to as usize, to as usize + LOOK)
}

fn word_at(at: usize) -> u32 {
    // SAFETY: inside the stack region or its snapshot.
    unsafe { core::ptr::read_volatile(at as *const u32) }
}

/// Bytes of stack used since `paint`, counted from the top of the painted range.
fn depth((bottom, top): (usize, usize)) -> usize {
    let first = (bottom..top).step_by(4).find(|&at| word_at(at) != PAINT);
    first.map_or(0, |at| top - at)
}

/// Whether the eight bytes `needle` lie anywhere in the range.
fn holds((bottom, top): (usize, usize), needle: &[u8]) -> bool {
    // SAFETY: the snapshot of the painted range, read as bytes.
    let stack = unsafe { core::slice::from_raw_parts(bottom as *const u8, top - bottom) };
    stack.windows(needle.len()).any(|window| window == needle)
}

/// The first `L` bytes.
fn full<const L: usize>(bytes: &[u8]) -> [u8; L] {
    core::array::from_fn(|k| bytes[k])
}

// Each call `stack` looks behind, in a frame of its own under the caller's: the hashes are inlined into whoever
// calls them, and the search covers only what lies below the caller's stack pointer.
#[inline(never)]
fn th_apart(p: &[u8; 20], adrs: &[u8; 22], x: &[u8; 20]) -> [u8; 20] {
    th(p, adrs, x)
}

#[inline(never)]
fn hash_secret_apart(a: &[u8; 32], b: &[u8]) -> [u8; 32] {
    hash_secret(&[a, b])
}

#[inline(never)]
fn hasher_apart(a: &[u8; 32], b: &[u8]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(a).update(b);
    hasher.finalize()
}

#[inline(never)]
fn shake256_apart(p: &[u8; 20], adrs: &[u8; 22], seed: &[u8; 32], out: &mut [u8; 1600]) {
    shake256(&[p, adrs, seed], out)
}

#[inline(never)]
fn chain_apart(p: &[u8; 20], start: [u8; 20]) -> [u8; 20] {
    lean_core::xmss::chain(p, 9, 5, 0, 3, start)
}

/// The words, in the assembly's form (a lane's even bits, then its odd bits), of the sponge that absorbed `input`
/// with Keccak's padding: `[0]` before its last permutation, `[1]` after.
fn sponge_words(input: &[u8]) -> [[u32; 50]; 2] {
    let mut lanes = [0; 25];
    let blocks = input.chunks_exact(136);
    let input = blocks.remainder();
    for block in blocks {
        for (lane, bytes) in lanes.iter_mut().zip(block.chunks(8)) {
            *lane ^= u64::from_le_bytes(full(bytes));
        }
        portable::keccak_f(&mut lanes);
    }
    let mut bytes = [0; 200];
    bytes[..input.len()].copy_from_slice(input);
    bytes[input.len()] = 1;
    bytes[135] |= 0x80;
    for (lane, bytes) in lanes.iter_mut().zip(bytes.chunks(8)) {
        *lane ^= u64::from_le_bytes(full(bytes));
    }
    let words = |lanes: &[u64; 25]| {
        core::array::from_fn(|i| (0..32).fold(0, |w, j| w | ((lanes[i / 2] >> (2 * j + i % 2)) as u32 & 1) << j))
    };
    let before = words(&lanes);
    portable::keccak_f(&mut lanes);
    [before, words(&lanes)]
}

/// Whether any of `words` that is not all zeros or a padding bit alone lies in the range.
fn holds_word((bottom, top): (usize, usize), words: &[u32; 50]) -> bool {
    (bottom..top).step_by(4).map(word_at).any(|word| word.count_ones() > 1 && words.contains(&word))
}

/// What the code leaves under the stack pointer, and how deep it goes. Checked: the permutation's frame is zeroed
/// (66 words in a row) and no word of the state it returned is left; after `th`, `hash_secret` (one block and two),
/// a `Hasher`, `shake256` and the signer's chain neither the input nor the output beyond what the caller got is
/// anywhere in the used stack, and after the first three no word of the sponge's state before or after its last
/// permutation either.
fn stack() {
    let mut rng = Rng(77);
    let mut state = State::new();
    state.words_mut().iter_mut().for_each(|w| *w = rng.next() as u32);
    let range = paint(sp());
    black_box(&mut state).permute();
    let range = snapshot(range);
    let used = depth(range);
    let words = (range.1 - used..range.1).step_by(4).map(word_at);
    let (mut zeros, mut longest, mut left) = (0, 0, 0);
    for word in words {
        zeros = if word == 0 { zeros + 1 } else { 0 };
        longest = longest.max(zeros);
        left += usize::from(word != 0 && state.words_mut().contains(&word));
    }
    hprintln!("stack: permute {} B, {} zeroed words in a row, {} state words left", used, longest, left);
    assert!(longest >= 66 && left == 0, "the permutation left its frame behind");

    let (mut secret, mut p, mut adrs) = ([0; 232], [0; 20], [0; 22]);
    rng.fill(&mut secret);
    rng.fill(&mut p);
    rng.fill(&mut adrs);
    let head: [u8; 32] = full(&secret);

    let mut input = [0; 62];
    input[..20].copy_from_slice(&p);
    input[20..42].copy_from_slice(&adrs);
    input[42..].copy_from_slice(&secret[..20]);
    let digest = portable::hash(&input);
    let [before, after] = sponge_words(&input);
    let value: [u8; 20] = full(&secret);
    let range = paint(sp());
    let out = black_box(th_apart(black_box(&p), &adrs, &value));
    let range = snapshot(range);
    assert!(out[..] == digest[..20]);
    // The chain value that went in, and the 12 bytes of the digest beyond the 20 that came out.
    assert!(!holds(range, &secret[..8]) && !holds(range, &secret[12..20]), "th left its input");
    assert!([16, 20, 24].iter().all(|&at| !holds(range, &digest[at..at + 8])), "th left its digest");
    assert!(!holds_word(range, &before) && !holds_word(range, &after), "th left its state");
    hprintln!("stack: th of 62 bytes {} B", depth(range));

    for len in [116, 232] {
        let input = &secret[..len];
        let want = portable::hash(input);
        // Made before the stack is painted, or this would leave them there itself.
        let states = sponge_words(input);
        let clean = |range, name: &str| {
            assert!((0..len - 8).step_by(4).all(|at| !holds(range, &input[at..at + 8])), "{name} left its input");
            assert!(states.iter().all(|words| !holds_word(range, words)), "{name} left its state");
            hprintln!("stack: {} of {} bytes {} B", name, len, depth(range));
        };
        let range = paint(sp());
        let out = black_box(hash_secret_apart(black_box(&head), &input[32..]));
        let range = snapshot(range);
        clean(range, "hash_secret");
        assert!(out == want);
        let range = paint(sp());
        let out = black_box(hasher_apart(black_box(&head), &input[32..]));
        let range = snapshot(range);
        clean(range, "Hasher");
        assert!(out == want);
    }

    // The signer's chain: of the three values it makes, only the last, which it returns, may stay. The start is this
    // function's own, and may be on the stack as registers of ours the callee saved; `signature` looks for starts.
    let below: [[u8; 20]; 3] = core::array::from_fn(|steps| lean_core::xmss::chain(&p, 9, 5, 0, steps, value));
    let range = paint(sp());
    let end = black_box(chain_apart(black_box(&p), value));
    let range = snapshot(range);
    assert!(below[1..].iter().all(|v| !holds(range, &v[..8]) && !holds(range, &v[12..])), "chain left a value below its end");
    hprintln!("stack: chain of 3 steps {} B", depth(range));
    assert!(end == lean_core::xmss::chain(&p, 9, 5, 2, 1, below[2]));

    let mut starts = [0; 1600];
    let range = paint(sp());
    shake256_apart(black_box(&p), &adrs, &head, &mut starts);
    let range = snapshot(range);
    assert!((0..24).step_by(4).all(|at| !holds(range, &secret[at..at + 8])), "shake256 left its input");
    assert!((0..1592).step_by(8).all(|at| !holds(range, &starts[at..at + 8])), "shake256 left its output");
    hprintln!("stack: shake256 of 74 bytes to 1600 {} B", depth(range));
}

/// A store that gives back what it was given.
struct Echo;

impl Platform for Echo {
    fn cycles(&self) -> u32 {
        0
    }

    fn commit(&mut self, record: &[u8; RECORD_LEN]) -> Option<[u8; RECORD_LEN]> {
        Some(*record)
    }
}

#[inline(never)]
fn new_apart() -> Signer {
    Signer::new()
}

#[inline(never)]
fn begin_apart(signer: &mut Signer, e: u32, m: &Message, leaf: &Node, path: &[Node; 32]) -> Result<Node, Refusal> {
    signer.begin(&mut Echo, e, m, leaf, path).map(|(r0, _)| r0)
}

#[inline(never)]
fn finish_apart(signer: &mut Signer, e: u32, m: &Message, c: u32, out: &mut [u8; SIG_LEN]) -> Result<(), Refusal> {
    signer.finish(&mut Echo, e, m, c, out).map(|_| ())
}

fn unhex(text: &str, out: &mut [u8]) {
    let nibble = |c: u8| (c as char).to_digit(16).unwrap() as u8;
    assert!(text.len() == 2 * out.len());
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = nibble(pair[0]) << 4 | nibble(pair[1]);
    }
}

/// The signer itself, begin and finish, on the first of testdata's leaves: the signature upstream `sign` made comes
/// out, and neither `SK.prf`, nor what R0's hash gave beyond R0, nor a chain value below the one the signature opens is
/// left on the stack.
fn signature() {
    let mut words = include_str!("../../../lean-core/testdata/vectors.txt").lines().next().unwrap().split(' ');
    let (mut m, mut want, mut out) = ([0; 40], [0; SIG_LEN], [0; SIG_LEN]);
    let (text_m, text_sig) = (words.nth(2).unwrap(), words.next().unwrap());
    unhex(text_m, &mut m);
    unhex(text_sig, &mut want);
    let e = u32::from_be_bytes(full(&want));
    let (p, root): (Node, Node) = (full(&PUBLIC_KEY), full(&PUBLIC_KEY[20..]));
    let randomizer: Node = full(&want[4..]);
    let values: [Node; 80] = core::array::from_fn(|i| full(&want[24 + 20 * i..]));
    let path: [Node; 32] = core::array::from_fn(|i| full(&want[1624 + 20 * i..]));
    let leaf = wots_leaf(&p, &root, e, &m, &randomizer, &values).unwrap();
    let (mut p_again, mut sk_prf, mut starts) = ([0; 20], [0; 32], [[0; 20]; 80]);
    lean_core::xmss::key_values(&SEED, &(0..=(1 << B) - 1), &mut p_again, &mut sk_prf);
    lean_core::xmss::wots_secrets(&p, &SEED, e, &mut starts);
    // Chain `i` at positions 0, 1 and 2; those below its digit stay secret.
    let hidden: [[Node; 3]; 80] = core::array::from_fn(|i| {
        core::array::from_fn(|steps| lean_core::xmss::chain(&p, e, i, 0, steps, starts[i]))
    });
    let digits: [usize; 80] =
        core::array::from_fn(|i| hidden[i].iter().position(|value| *value == values[i]).unwrap_or(3));
    assert!(digits.iter().sum::<usize>() == 160);
    let prf_digest = portable::hash_secret(&[&sk_prf, &p, &FRAME, &m, &e.to_be_bytes()]);
    let no_key = |range, name: &str| {
        assert!((0..=24).step_by(4).all(|at| !holds(range, &sk_prf[at..at + 8])), "{name} left SK.prf");
        assert!([16, 20, 24].iter().all(|&at| !holds(range, &prf_digest[at..at + 8])), "{name} left R0's digest");
        for (i, chain) in hidden.iter().enumerate() {
            for value in &chain[..digits[i]] {
                assert!(!holds(range, &value[..8]) && !holds(range, &value[12..]), "{name} left a value below chain {i}'s");
            }
        }
    };

    let range = paint(sp());
    let mut signer = new_apart();
    let range = snapshot(range);
    no_key(range, "new");
    assert!(signer.next_leaf() == e);
    let range = paint(sp());
    let begun = begin_apart(&mut signer, e, &m, &leaf, &path);
    let range = snapshot(range);
    let r0 = begun.unwrap();
    no_key(range, "begin");
    hprintln!("stack: begin {} B", depth(range));
    assert!(r0[..] == prf_digest[..20]);
    let c = u32::from_be_bytes(full(&randomizer[16..])).wrapping_sub(u32::from_be_bytes(full(&r0[16..])));
    let range = paint(sp());
    let finished = finish_apart(&mut signer, e, &m, c, &mut out);
    let range = snapshot(range);
    finished.unwrap();
    no_key(range, "finish");
    hprintln!("stack: finish {} B", depth(range));
    assert!(out == want, "the signature is not upstream's");
}

#[entry]
fn main() -> ! {
    hprintln!("keccak-m33-qemu: {}", keccak_m33::IMPL);
    assert!(keccak_m33::IMPL == "keccak-m33/thumbv8m-asm" && lean_core::HASH_IMPL == keccak_m33::IMPL);
    let checks: [(&str, fn()); 5] = [
        ("known answers", known_answers),
        ("the assembly against the portable path", against_portable),
        ("whole leaves against upstream", leaves),
        ("stack", stack),
        ("a whole signature against upstream", signature),
    ];
    for (name, check) in checks {
        check();
        hprintln!("ok {}", name);
    }
    hprintln!("PASS {} checks", checks.len());
    debug::exit(debug::EXIT_SUCCESS);
    loop {}
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    hprintln!("FAIL {}", info);
    debug::exit(debug::EXIT_FAILURE);
    loop {}
}

#[exception]
unsafe fn HardFault(frame: &ExceptionFrame) -> ! {
    hprintln!("FAIL HardFault: {:?}", frame);
    debug::exit(debug::EXIT_FAILURE);
    loop {}
}
