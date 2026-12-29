//! The Thumb-2 core (Cortex-M33; ARMv8-M Mainline, no DSP or FP instruction). Our own code.
//!
//! A lane is held as two words: its even bits, then its odd bits (bit `j` of a word is bit `2j` or `2j + 1` of
//! the lane). `keccak_m33_permute` (written by `build.rs`, described there) works on that form;
//! `keccak_m33_absorb` and `keccak_m33_extract` convert lanes on the way in and out, 16 instructions a word: four
//! swaps of bit groups bring a word's even bits to its low half and its odd bits to its high half, or back.
//! All of it is straight-line but for loops over public counts, with no data-dependent address.
use crate::{Core, Words};

core::arch::global_asm!(include_str!(concat!(env!("OUT_DIR"), "/permute.s")), options(raw));

core::arch::global_asm!(
    "    .pushsection .text.keccak_m33_lanes,\"ax\",%progbits\n",
    r#"
    @ \w: even bits to the low half, odd bits to the high half. \t is scratch.
    .macro keccak_m33_split w, t
    eor \t, \w, \w, lsr #1
    and \t, \t, #0x22222222
    eor \w, \w, \t
    eor \w, \w, \t, lsl #1
    eor \t, \w, \w, lsr #2
    and \t, \t, #0x0c0c0c0c
    eor \w, \w, \t
    eor \w, \w, \t, lsl #2
    eor \t, \w, \w, lsr #4
    and \t, \t, #0x00f000f0
    eor \w, \w, \t
    eor \w, \w, \t, lsl #4
    eor \t, \w, \w, lsr #8
    and \t, \t, #0x0000ff00
    eor \w, \w, \t
    eor \w, \w, \t, lsl #8
    .endm

    @ The inverse: the same swaps, last first.
    .macro keccak_m33_join w, t
    eor \t, \w, \w, lsr #8
    and \t, \t, #0x0000ff00
    eor \w, \w, \t
    eor \w, \w, \t, lsl #8
    eor \t, \w, \w, lsr #4
    and \t, \t, #0x00f000f0
    eor \w, \w, \t
    eor \w, \w, \t, lsl #4
    eor \t, \w, \w, lsr #2
    and \t, \t, #0x0c0c0c0c
    eor \w, \w, \t
    eor \w, \w, \t, lsl #2
    eor \t, \w, \w, lsr #1
    and \t, \t, #0x22222222
    eor \w, \w, \t
    eor \w, \w, \t, lsl #1
    .endm

    @ void keccak_m33_absorb(u32 *state, const u8 *bytes, u32 lanes): XORs `lanes` >= 1 lanes of 8 little-endian
    @ bytes, at any alignment, into the state's first lanes. Stack: 16 bytes of saved registers.
    .p2align 2
    .global keccak_m33_absorb
    .type keccak_m33_absorb,%function
    .thumb_func
keccak_m33_absorb:
    push {r4, r5, r6, lr}
1:
    ldr r3, [r1], #4
    ldr r12, [r1], #4
    keccak_m33_split r3, r4
    keccak_m33_split r12, r4
    ldrd r5, r6, [r0]
    mov r4, r3
    bfi r4, r12, #16, #16       @ the even bits: both low halves
    lsrs r3, r3, #16
    bfi r12, r3, #0, #16        @ the odd bits: both high halves
    eors r4, r5
    eor r12, r12, r6
    strd r4, r12, [r0], #8
    subs r2, #1
    bne 1b
    movs r3, #0
    mov r12, r3
    pop {r4, r5, r6, pc}
    .size keccak_m33_absorb, . - keccak_m33_absorb

    @ void keccak_m33_extract(const u32 *state, u8 *bytes, u32 lanes): the state's first `lanes` >= 1 lanes as
    @ 8 little-endian bytes each, to any alignment. Stack: 8 bytes of saved registers.
    .p2align 2
    .global keccak_m33_extract
    .type keccak_m33_extract,%function
    .thumb_func
keccak_m33_extract:
    push {r4, lr}
1:
    ldrd r3, r12, [r0], #8
    mov r4, r3
    bfi r4, r12, #16, #16       @ the low word's even bits, then its odd bits
    lsrs r3, r3, #16
    bfi r12, r3, #0, #16        @ the high word's
    keccak_m33_join r4, r3
    keccak_m33_join r12, r3
    str r4, [r1], #4
    str r12, [r1], #4
    subs r2, #1
    bne 1b
    movs r3, #0
    mov r12, r3
    pop {r4, pc}
    .size keccak_m33_extract, . - keccak_m33_extract

    @ void keccak_m33_keep(const void *p): does nothing. `wipe` passes it the memory it filled.
    .global keccak_m33_keep
    .type keccak_m33_keep,%function
    .thumb_func
keccak_m33_keep:
    bx lr
    .size keccak_m33_keep, . - keccak_m33_keep

    .popsection
"#,
    options(raw)
);

extern "C" {
    pub fn keccak_m33_permute(state: *mut u32);
    fn keccak_m33_absorb(state: *mut u32, bytes: *const u8, lanes: usize);
    fn keccak_m33_extract(state: *const u32, bytes: *mut u8, lanes: usize);
    pub fn keccak_m33_keep(p: *const u8);
}

/// The assembly as a [`Core`].
pub struct Asm;

impl Core for Asm {
    fn absorb(state: &mut Words, bytes: &[u8]) {
        let lanes = bytes.len() / 8;
        assert!(lanes <= state.len() / 2);
        if lanes != 0 {
            // SAFETY: the callee reads `8 lanes` bytes of `bytes` and updates the first `2 lanes` words of `state`.
            unsafe { keccak_m33_absorb(state.as_mut_ptr(), bytes.as_ptr(), lanes) }
        }
    }

    fn permute(state: &mut Words) {
        // SAFETY: the callee updates the 50 words of `state` and keeps to the AAPCS.
        unsafe { keccak_m33_permute(state.as_mut_ptr()) }
    }

    fn extract(state: &Words, bytes: &mut [u8]) {
        let lanes = bytes.len() / 8;
        assert!(lanes <= state.len() / 2);
        if lanes != 0 {
            // SAFETY: the callee reads the first `2 lanes` words of `state` and writes `8 lanes` bytes of `bytes`.
            unsafe { keccak_m33_extract(state.as_ptr(), bytes.as_mut_ptr(), lanes) }
        }
    }
}
