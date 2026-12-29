//! Keccak-f\[1600\] for the Cortex-M33 and the hashes the signer needs over it, byte for byte those of upstream
//! `keccak256` (leanVM): [`keccak_f`], [`hash`], [`hash_secret`], [`th`], [`shake256`], [`Hasher`], [`wipe`].
//!
//! Two paths compute the same thing. On `thumbv8m.main` targets the sponge works in Thumb-2 assembly
//! (`build.rs` writes the permutation, `src/m33.rs` holds the rest); everywhere else, and beside it on the board
//! for the tests ([`portable`]), in plain Rust. [`IMPL`] names the one in use.
//!
//! # Secrets
//! Every function here treats its input as secret, more than upstream does (`hash` and `th` there leave their
//! sponge behind):
//! - each sponge's state and block buffer, every padded or squeezed copy and `th`'s 32-byte digest are wiped
//!   before the function returns or the [`Hasher`] is dropped (`qemu/` looks for input and digest bytes in the
//!   stack afterwards);
//! - the assembly spills state only into its own stack frame and zeroes that, r1-r3, r12 and lr before returning;
//!   it uses no FP register;
//! - [`wipe`] cannot be optimized away on either path (see there).
//!
//! What is not reached, as upstream: the caller's own copies (inputs, the returned digest), and what the compiler
//! spills on its own in the Rust around the assembly (saved registers, moved return values).
//! An interrupt taken while a hash runs stacks r0-r3, r12, lr, pc and xPSR (8 words, 26 with the FP context) under
//! the running frame, and its handler may push r4-r11: up to 12 words of the state of that moment (r1-r6, r8-r12, lr)
//! stay below the stack pointer until something overwrites them. Nothing here masks interrupts.
//!
//! # Timing
//! No branch, memory address or instruction timing depends on data, only on lengths.
//!
//! # Stack
//! The permutation: 304 bytes (36 of saved registers, a 268-byte frame). `absorb` 16, `extract` 8. Above them a
//! one-block hash keeps its state and block (336 bytes) in its caller's frame, a longer input or a [`Hasher`] a
//! sponge of 340. As run on a Cortex-M33 under QEMU (`qemu/`): three chain steps of the signer 784 bytes in all,
//! a `Hasher` to its digest 696.
#![no_std]

#[doc(hidden)]
pub mod kat;
mod tables;

use core::marker::PhantomData;
use tables::{RC, RHO};

/// Digest length in bytes. Keccak-256 throughout.
pub const OUT_LEN: usize = 32;
/// A digest.
pub type Hash = [u8; OUT_LEN];
/// Sponge rate in bytes: `1600 - 2·256` bits.
pub const RATE: usize = 136;
/// Lanes in the state.
pub const STATE_LANES: usize = 25;
/// Bytes of FIPS 205's compressed address, the tweak of [`th`].
pub const ADRS_LEN: usize = 22;
/// A compressed address.
pub type Adrs = [u8; ADRS_LEN];

/// Keccak's padding starts with this byte, SHAKE256's with the next; both end with the rate's top bit.
const PAD_FIRST: u8 = 0x01;
const SHAKE_PAD_FIRST: u8 = 0x1F;
const PAD_LAST: u8 = 0x80;

/// The code that computes the hashes of this build.
pub const IMPL: &str = if cfg!(keccak_m33_asm) { "keccak-m33/thumbv8m-asm" } else { "keccak-m33/portable" };

/// The state: two words a lane, lane `x + 5y` at words `2 (x + 5y)` and the next. What the two words are is the
/// core's choice; all zero is the empty sponge for every core.
type Words = [u32; 2 * STATE_LANES];
/// The word and bit of the padding's last bit, bit 63 of the rate's last lane: bit 31 of that lane's second word
/// both as a high half ([`Portable`]) and as the odd bits (the assembly).
const END_WORD: usize = 2 * (RATE / 8) - 1;
const END_BIT: u32 = 1 << 31;

/// The three steps of a sponge. Lanes are 8 little-endian bytes; `bytes.len()` is a multiple of 8, at most 200.
#[doc(hidden)]
pub trait Core {
    /// XORs `bytes` into the first lanes.
    fn absorb(state: &mut Words, bytes: &[u8]);
    /// Keccak-f\[1600\].
    fn permute(state: &mut Words);
    /// Writes the first lanes into `bytes`.
    fn extract(state: &Words, bytes: &mut [u8]);
}

/// The plain Rust core: a lane's words are its low and high halves.
#[doc(hidden)]
pub struct Portable;

impl Core for Portable {
    fn absorb(state: &mut Words, bytes: &[u8]) {
        for (word, chunk) in state.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *word ^= u32::from_le_bytes(*chunk);
        }
    }

    fn permute(state: &mut Words) {
        let mut a: [u64; STATE_LANES] =
            core::array::from_fn(|i| u64::from(state[2 * i]) | u64::from(state[2 * i + 1]) << 32);
        for rc in RC {
            let c: [u64; 5] = core::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
            let mut b = [0; STATE_LANES];
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = (a[x + 5 * y] ^ d).rotate_left(RHO[x + 5 * y]);
                }
            }
            for y in 0..5 {
                for x in 0..5 {
                    a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
                }
            }
            a[0] ^= rc;
        }
        for (i, lane) in a.iter().enumerate() {
            (state[2 * i], state[2 * i + 1]) = (*lane as u32, (*lane >> 32) as u32);
        }
        wipe(&mut a);
    }

    fn extract(state: &Words, bytes: &mut [u8]) {
        for (word, chunk) in state.iter().zip(bytes.as_chunks_mut::<4>().0) {
            *chunk = word.to_le_bytes();
        }
    }
}

#[cfg(keccak_m33_asm)]
#[doc(hidden)]
pub mod m33;

/// The core this build hashes with.
#[cfg(keccak_m33_asm)]
type Native = m33::Asm;
#[cfg(not(keccak_m33_asm))]
type Native = Portable;

/// Overwrites `items` with their defaults before the memory is dropped: a seed, a PRF key, or what is derived from
/// them. As upstream `keccak256::wipe`, but the fill cannot be removed: with the assembly it is handed to a
/// function the compiler cannot see into, elsewhere every store is volatile. Copies the caller or the compiler
/// made elsewhere are not reached.
pub fn wipe<T: Copy + Default>(items: &mut [T]) {
    #[cfg(keccak_m33_asm)]
    {
        items.fill(T::default());
        // SAFETY: the callee takes a pointer and returns; to the compiler it may read all of `items`.
        unsafe { m33::keccak_m33_keep(items.as_ptr().cast()) }
    }
    #[cfg(not(keccak_m33_asm))]
    for item in items.iter_mut() {
        // SAFETY: a valid, aligned, exclusive place of a `Copy` type.
        unsafe { core::ptr::write_volatile(item, T::default()) }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// A sponge over core `C`; [`Hasher`] is the one to use. The state and the buffer are wiped when it is dropped.
#[doc(hidden)]
pub struct Sponge<C: Core = Native> {
    state: Words,
    buf: [u8; RATE],
    /// Bytes currently in `buf`, in `0..RATE`.
    buf_len: usize,
    core: PhantomData<C>,
}

/// Streaming [`hash`], as upstream `keccak256::Hasher`.
pub type Hasher = Sponge<Native>;

impl<C: Core> Sponge<C> {
    pub fn new() -> Self {
        Self {
            state: [0; 2 * STATE_LANES],
            buf: [0; RATE],
            buf_len: 0,
            core: PhantomData,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) -> &mut Self {
        while !data.is_empty() {
            let take = (RATE - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == RATE {
                C::absorb(&mut self.state, &self.buf);
                C::permute(&mut self.state);
                self.buf_len = 0;
            }
        }
        self
    }

    /// The digest of what was absorbed so far, through a padded copy of the last block; the copies are wiped.
    pub fn finalize(&self) -> Hash {
        let mut out = [0; OUT_LEN];
        self.finalize_into(&mut out);
        out
    }

    /// [`Self::finalize`] straight into `out`, for a digest the caller wipes: no other copy of it is made.
    pub fn finalize_into(&self, out: &mut Hash) {
        let (mut state, mut block) = (self.state, [0; RATE]);
        block[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        block[self.buf_len] ^= PAD_FIRST;
        block[RATE - 1] ^= PAD_LAST;
        C::absorb(&mut state, &block);
        C::permute(&mut state);
        C::extract(&state, out);
        wipe(&mut state);
        wipe(&mut block);
    }

    /// Ends the input in place: the padding starting with `first`, and the permutation. Only the lanes that hold
    /// input or `first` are absorbed (the rest of the block is zero), the padding's last bit apart.
    fn close(&mut self, first: u8) {
        let end = self.buf_len / 8 * 8 + 8;
        self.buf[self.buf_len] = first;
        self.buf[self.buf_len + 1..end].fill(0);
        C::absorb(&mut self.state, &self.buf[..end]);
        self.state[END_WORD] ^= END_BIT;
        C::permute(&mut self.state);
    }
}

/// After the last block's permutation: the output's bytes into `out`, block by block.
#[inline]
fn squeeze<C: Core>(state: &mut Words, out: &mut [u8]) {
    let mut blocks = out.chunks_mut(RATE).peekable();
    while let Some(block) = blocks.next() {
        if block.len() % 8 == 0 {
            C::extract(state, block);
        } else {
            let mut lanes = [0; RATE];
            C::extract(state, &mut lanes[..block.len().next_multiple_of(8)]);
            block.copy_from_slice(&lanes[..block.len()]);
            wipe(&mut lanes);
        }
        if blocks.peek().is_some() {
            C::permute(state);
        }
    }
}

/// A whole sponge at once: `parts` concatenated, the padding starting with `first`, `out.len()` bytes out, and
/// everything wiped. An input of one block, the signer's usual case, is put together here, inlined where the
/// lengths are known, so the copies are a few loads and stores and no sponge object is made (nor moved: a sponge
/// returned by value would leave a copy that nothing wipes). A longer one goes through [`longer`].
#[inline(always)]
fn once<C: Core>(parts: &[&[u8]], first: u8, out: &mut [u8]) {
    let len: usize = parts.iter().map(|part| part.len()).sum();
    if len >= RATE {
        return longer::<C>(parts, first, out);
    }
    let (mut state, mut block, mut at) = ([0; 2 * STATE_LANES], [0; RATE], 0);
    for part in parts {
        copy(&mut block[at..at + part.len()], part);
        at += part.len();
    }
    // Only the lanes that hold input or `first` are absorbed (the rest of the block is zero, and stays so), the
    // padding's last bit apart.
    block[len] = first;
    let used = &mut block[..len / 8 * 8 + 8];
    C::absorb(&mut state, used);
    state[END_WORD] ^= END_BIT;
    C::permute(&mut state);
    squeeze::<C>(&mut state, out);
    wipe(&mut state);
    wipe(used);
}

/// Copies `from` into `to`, of the same length, 16 bytes at a time: where the length is known each piece is four
/// loads and stores, while one `copy_from_slice` of 20 bytes is a call to the general `memcpy`.
#[inline(always)]
fn copy(to: &mut [u8], from: &[u8]) {
    for (to, from) in to.chunks_mut(16).zip(from.chunks(16)) {
        to.copy_from_slice(from);
    }
}

/// [`once`] for an input of more than one block, through a [`Sponge`], which wipes itself.
#[inline(never)]
fn longer<C: Core>(parts: &[&[u8]], first: u8, out: &mut [u8]) {
    let mut sponge = Sponge::<C>::new();
    for part in parts {
        sponge.update(part);
    }
    sponge.close(first);
    squeeze::<C>(&mut sponge.state, out);
}

impl<C: Core> Drop for Sponge<C> {
    fn drop(&mut self) {
        wipe(&mut self.state);
        wipe(&mut self.buf);
    }
}

impl<C: Core> Clone for Sponge<C> {
    fn clone(&self) -> Self {
        Self { state: self.state, buf: self.buf, buf_len: self.buf_len, core: PhantomData }
    }
}

impl<C: Core> Default for Sponge<C> {
    fn default() -> Self {
        Self::new()
    }
}

/// The public functions over one core: the crate's own over [`Native`], and [`portable`]'s.
macro_rules! over {
    ($core:ty) => {
        /// The Keccak-f\[1600\] permutation, in place, on 25 little-endian lanes, lane `x + 5y` holding `A[x, y]`:
        /// upstream `keccak256::keccak_f`. The lanes are converted to the core's form and back; a hash is not.
        pub fn keccak_f(a: &mut [u64; STATE_LANES]) {
            let (mut state, mut bytes) = ([0; 2 * STATE_LANES], [0; 8 * STATE_LANES]);
            for (chunk, lane) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(a.iter()) {
                *chunk = lane.to_le_bytes();
            }
            <$core as Core>::absorb(&mut state, &bytes);
            <$core as Core>::permute(&mut state);
            <$core as Core>::extract(&state, &mut bytes);
            for (lane, chunk) in a.iter_mut().zip(bytes.as_chunks::<8>().0) {
                *lane = u64::from_le_bytes(*chunk);
            }
            wipe(&mut state);
            wipe(&mut bytes);
        }

        /// Keccak-256 of `data`, Ethereum's `keccak256`: upstream `keccak256::hash`.
        #[inline(always)]
        pub fn hash(data: &[u8]) -> Hash {
            hash_secret(&[data])
        }

        /// [`hash`] of `parts` concatenated: upstream `keccak256::hash_secret`.
        #[inline(always)]
        pub fn hash_secret(parts: &[&[u8]]) -> Hash {
            let mut out = [0; OUT_LEN];
            once::<$core>(parts, PAD_FIRST, &mut out);
            out
        }

        /// SHAKE256 (FIPS 202) of `parts` concatenated, read to `out.len()` bytes: upstream `keccak256::shake256`.
        #[inline(always)]
        pub fn shake256(parts: &[&[u8]], out: &mut [u8]) {
            once::<$core>(parts, SHAKE_PAD_FIRST, out);
        }

        /// The tweakable hash of leanXMSS, `Th(P, A, x) = Truncate_N(Keccak-256(P | A | x))`: upstream
        /// `keccak256::th`.
        #[inline(always)]
        pub fn th<const N: usize>(p: &[u8; N], a: &Adrs, x: &[u8]) -> [u8; N] {
            hash_prefix(&[p, a, x])
        }

        /// The first `N <= 32` bytes of [`hash_secret`]; the rest of the digest is wiped.
        #[inline(always)]
        pub fn hash_prefix<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
            // Only the lanes that hold the `N` bytes are read out.
            let (mut digest, mut out) = ([0; OUT_LEN], [0; N]);
            once::<$core>(parts, PAD_FIRST, &mut digest[..N.next_multiple_of(8)]);
            copy(&mut out, &digest[..N]);
            wipe(&mut digest);
            out
        }
    };
}

over!(Native);

/// The same functions in plain Rust on every target: what the assembly is tested against on the board's CPU.
#[doc(hidden)]
pub mod portable {
    use super::*;
    over!(Portable);
}

/// A sponge state in the form the hashes of this build permute it in (not upstream's lanes: [`keccak_f`] takes
/// those). For timing the permutation alone.
pub struct State(Words);

impl State {
    pub const fn new() -> Self {
        Self([0; 2 * STATE_LANES])
    }

    /// Keccak-f\[1600\] on the state, as every hash here calls it.
    pub fn permute(&mut self) {
        Native::permute(&mut self.0)
    }

    /// The state's words, lane `x + 5y` at `2 (x + 5y)` and the next; their meaning is the core's.
    pub fn words_mut(&mut self) -> &mut [u32; 2 * STATE_LANES] {
        &mut self.0
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}
