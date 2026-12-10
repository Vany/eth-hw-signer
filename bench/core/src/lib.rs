//! M0 bench core: the three measured ops, the vector checks and the report
//! lines. The vectors are build-time consts (build.rs); timing goes through
//! [`Clock`] — `None` = no real clock (QEMU: function only, not timing);
//! output goes through `core::fmt::Write`, so each runner (semihosting,
//! RTT+RAM buffer) prints the same report its own way.
//!
//! The ops over every sign vector (ethereum/bls12-381-tests v0.1.2):
//! 1. `hash_to_curve` — `blst_hash_to_g2` of the message with the Ethereum
//!    POP DST (`signer_core::bls::DST`, the ciphersuite the vectors were
//!    generated with);
//! 2. `scalar_mult` — `blst_p2_mult` of that point by the secret key; the
//!    compressed result must equal the vector's output;
//! 3. `full_sign` — signer-core's `bls` `SecretKey` sign (the real device
//!    path); the result must equal the vector's output.
//! Plus: the zero secret key must be refused, and every hash_to_G2 vector
//! through `blst_hash_to_g2` with the hash_to_G2 suite's own DST, affine
//! x,y equal.
#![no_std]

use core::fmt::Write;
use fw_measure::{high_water, paint, painted_bottom, stack_region, CountingHeap};
use signer_core::bls::{sign, SecretKey, DST};

pub mod vectors {
    include!(concat!(env!("OUT_DIR"), "/vectors.rs"));
}
use vectors::{G2, SIGN, ZERO_PRIVKEY};

/// The hash_to_G2 suite's DST. Unlike the sign suite (whose POP DST is
/// signer-core's `bls::DST`), it is not in the vector files — the suite's
/// generator (main.py:102, v0.1.2) uses this one for every case; all four
/// vectors verify against it.
const G2_DST: &[u8] = b"QUUX-V01-CS02-with-BLS12381G2_XMD:SHA-256_SSWU_RO_";

/// The clock the ops are timed with. `None` = no real clock (QEMU: function
/// only, not timing); `hz` is what µs are computed from — never a constant.
pub trait Clock {
    fn now(&self) -> Option<u32>;
    fn hz(&self) -> Option<u32>;
}

// ---------------------------------------------------------------- ops

/// blst's raw point types (bindings at the crate root).
use blst::{blst_p2, blst_p2_affine};

/// op 1: hash the message to the curve (POP DST, empty augmentation — the
/// ciphersuite's calling convention, as blst's own `min_pk::sign` does).
fn op_hash_to_curve(msg: &[u8], out: &mut blst_p2) {
    // SAFETY: out is a valid blst_p2; msg/DST are readable for their lens;
    // aug is length 0, so the pointer is never dereferenced.
    unsafe {
        blst::blst_hash_to_g2(
            out,
            msg.as_ptr(),
            msg.len(),
            DST.as_ptr(),
            DST.len(),
            [].as_ptr(),
            0,
        )
    };
}

/// op 2: multiply the hashed point by the secret key.
///
/// blst's `pow256` scalar convention is LITTLE-endian bytes
/// (`blst_scalar_from_bendian` converts into it; the windowed multiplier
/// reads bit i from byte i/8 — ec_mult.h get_wval), so the big-endian key
/// bytes are reversed here. `nbits = 255`: every valid BLS secret key is
/// < r < 2^255, and 255 is what blst's own code passes for such keys.
fn op_scalar_mult(p: &blst_p2, sk_be: &[u8; 32], out: &mut blst_p2) {
    let mut le = *sk_be;
    le.reverse();
    // SAFETY: out/p are valid points; the 32 reversed bytes are a valid
    // little-endian pow256 scalar below 2^255.
    unsafe { blst::blst_p2_mult(out, p, le.as_ptr(), 255) };
}

/// The compressed form of a projective point (for comparing with the
/// vectors' outputs; not part of the timed ops).
fn compressed(p: &blst_p2) -> [u8; 96] {
    let mut aff = blst_p2_affine::default();
    let mut out = [0u8; 96];
    // SAFETY: aff/out are valid; p is a valid point.
    unsafe {
        blst::blst_p2_to_affine(&mut aff, p);
        blst::blst_p2_affine_compress(out.as_mut_ptr(), &aff);
    }
    out
}

// ---------------------------------------------------------------- report

/// Number of sign vectors (the sample count per op).
const N: usize = SIGN.len();

/// min/median/max of the samples, sorted in place (insertion sort: N is the
/// vector count, 9; core has no slice sort).
fn stats(samples: &mut [u32; N]) -> (u32, u32, u32) {
    for i in 1..samples.len() {
        let mut j = i;
        while j > 0 && samples[j - 1] > samples[j] {
            samples.swap(j - 1, j);
            j -= 1;
        }
    }
    (samples[0], samples[samples.len() / 2], samples[samples.len() - 1])
}

/// µs from cycles and the clock's hz — never from a constant.
fn us(cycles: u32, hz: u32) -> u64 {
    (cycles as u64 * 1_000_000) / hz as u64
}

/// One op line: n, then min/median/max cycles and µs (µs only when the
/// clock names its hz), or the pinned function-only line when it never
/// timed. Shape per the M0 runbook's "what a good run prints": every line
/// an `M0 …` line.
fn op_line<W: Write>(out: &mut W, name: &str, clock: &dyn Clock, samples: &mut [u32; N], timed: bool) {
    if !timed {
        // The pinned QEMU line: no real clock, the run proves function only.
        let _ = writeln!(out, "M0 op={name} n={} cycles=n/a (qemu: function only, not timing)", samples.len());
        return;
    }
    let (min, med, max) = stats(samples);
    let _ = match clock.hz() {
        Some(hz) => writeln!(
            out,
            "M0 op={name} n={} min={min} med={med} max={max} cycles us={}/{}/{}",
            samples.len(),
            us(min, hz),
            us(med, hz),
            us(max, hz)
        ),
        None => writeln!(out, "M0 op={name} n={} min={min} med={med} max={max} cycles", samples.len()),
    };
}

/// Run the bench and write the report. Every line goes through `out`; the
/// last line is exactly `M0 PASS` or `M0 FAIL <first failing check, vector
/// file name>`. Returns whether every check passed (the runner maps a
/// failure to a non-zero exit code).
///
/// The meters are self-checked first (`fw_measure::calibrate`, whose
/// asserts panic loudly), the heap peak window starts at the bench, the
/// stack is painted and CHECKED to be painted before measuring (a missing
/// paint is a FAIL, never a 0), and the first failing check stops the run.
pub fn run<W: Write>(clock: &dyn Clock, heap: &CountingHeap, out: &mut W) -> bool {
    fw_measure::calibrate(heap);
    heap.reset_peak();
    paint();
    if !painted_bottom() {
        let _ = writeln!(out, "M0 FAIL stack paint missing before measuring");
        return false;
    }

    // The first failing check, if any (vector file name + what failed), and
    // the vector counts for the report's vectors line.
    let mut fail: Option<(&'static str, &'static str)> = None;
    let mut sign_matched = 0usize;
    let mut g2_matched = 0usize;
    let mut zero_key = "unchecked";

    // op 1: hash_to_g2 (hash_to_curve) — timed over every sign vector (no
    // output to check; its correctness shows up in op 2's result).
    let mut q = blst_p2::default();
    let mut t1 = [0u32; N];
    let mut timed1 = false;
    for (i, v) in SIGN.iter().enumerate() {
        let a = clock.now();
        op_hash_to_curve(&v.msg, &mut q);
        let b = clock.now();
        if let (Some(a), Some(b)) = (a, b) {
            t1[i] = b.wrapping_sub(a);
            timed1 = true;
        }
    }
    op_line(out, "hash_to_g2", clock, &mut t1, timed1);

    // op 2: scalar mult — timed; the compressed result must equal the
    // vector's output (the hash of the same message is recomputed untimed:
    // op 2 is only the multiplication).
    let mut sig = blst_p2::default();
    let mut t2 = [0u32; N];
    let mut timed2 = false;
    for (i, v) in SIGN.iter().enumerate() {
        op_hash_to_curve(&v.msg, &mut q);
        let a = clock.now();
        op_scalar_mult(&q, &v.sk, &mut sig);
        let b = clock.now();
        if let (Some(a), Some(b)) = (a, b) {
            t2[i] = b.wrapping_sub(a);
            timed2 = true;
        }
        if compressed(&sig) != v.out {
            fail = Some((v.name, "scalar mult result != vector output"));
            break;
        }
        sign_matched += 1;
    }
    if fail.is_none() {
        op_line(out, "scalar_mult", clock, &mut t2, timed2);
    }

    // op 3: full sign, the real device path (signer-core's SecretKey sign).
    // Key construction is per-vector setup, untimed; the timed op is the
    // sign call. The result must equal the vector's output.
    let mut t3 = [0u32; N];
    let mut timed3 = false;
    if fail.is_none() {
        for (i, v) in SIGN.iter().enumerate() {
            let sk = match SecretKey::from_bytes(v.sk) {
                Ok(sk) => sk,
                Err(_) => {
                    fail = Some((v.name, "secret key refused by validation"));
                    break;
                }
            };
            let a = clock.now();
            let s = sign(&sk, &v.msg);
            let b = clock.now();
            if let (Some(a), Some(b)) = (a, b) {
                t3[i] = b.wrapping_sub(a);
                timed3 = true;
            }
            if s != v.out {
                fail = Some((v.name, "full sign result != vector output"));
                break;
            }
        }
    }
    if fail.is_none() {
        op_line(out, "full_sign", clock, &mut t3, timed3);
    }

    // The zero secret key must be refused by validation, never signed.
    if fail.is_none() {
        zero_key = if SecretKey::from_bytes(ZERO_PRIVKEY.0).is_ok() {
            fail = Some((ZERO_PRIVKEY.1, "zero secret key not refused"));
            "not_refused"
        } else {
            "refused"
        };
    }

    // Every hash_to_G2 vector through blst_hash_to_g2 with the suite's own
    // DST: affine x,y equal (a check, not one of the three timed ops).
    let mut p = blst_p2::default();
    if fail.is_none() {
        for v in G2.iter() {
            // SAFETY: as in op_hash_to_curve, with the suite's DST.
            unsafe {
                blst::blst_hash_to_g2(
                    &mut p,
                    v.msg.as_ptr(),
                    v.msg.len(),
                    G2_DST.as_ptr(),
                    G2_DST.len(),
                    [].as_ptr(),
                    0,
                )
            };
            let mut aff = blst_p2_affine::default();
            // SAFETY: aff is valid; p is a valid point.
            unsafe { blst::blst_p2_to_affine(&mut aff, &p) };
            let mut coord = [0u8; 48];
            for (got, want) in [
                (&aff.x.fp[0], &v.x[0]),
                (&aff.x.fp[1], &v.x[1]),
                (&aff.y.fp[0], &v.y[0]),
                (&aff.y.fp[1], &v.y[1]),
            ] {
                // SAFETY: coord is 48 writable bytes; got is a valid blst_fp.
                unsafe { blst::blst_bendian_from_fp(coord.as_mut_ptr(), got) };
                if coord != *want {
                    fail = Some((v.name, "affine x,y != vector output"));
                    break;
                }
            }
            if fail.is_some() {
                break;
            }
            g2_matched += 1;
        }
    }

    // The vectors line (runbook §2): what matched so far. sign counts the
    // op 2 vector-level checks (op 3's equality failures are named by the
    // FAIL line); on a green run everything is complete.
    let _ = writeln!(
        out,
        "M0 vectors sign={}/{} hash_to_G2={}/{} zero_key={zero_key}",
        sign_matched,
        SIGN.len(),
        g2_matched,
        G2.len()
    );

    // Meters: deepest stack since the paint, the stack region it is out
    // of, and the heap peak of the bench window.
    let _ = writeln!(
        out,
        "M0 stack_hw_bytes={}\nM0 stack_region_bytes={}\nM0 heap_peak_bytes={}",
        high_water(),
        stack_region(),
        heap.peak()
    );

    match fail {
        None => {
            let _ = writeln!(out, "M0 PASS");
            true
        }
        Some((file, what)) => {
            let _ = writeln!(out, "M0 FAIL {file}: {what}");
            false
        }
    }
}
