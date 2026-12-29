//! Writes the Thumb-2 assembly of Keccak-f[1600] for thumbv8m.main targets (`$OUT_DIR/permute.s`, which
//! `src/lib.rs` assembles with `global_asm!`) and sets `cfg(keccak_m33_asm)` there. Any other target gets the
//! portable path and no assembly. Our own code: nothing here is copied.
//!
//! The method. A lane is two 32-bit words, its even bits and its odd bits, so a 64-bit rotation is two 32-bit
//! ones, and a 32-bit rotation costs nothing on ARM when it rides on the second operand of the next `eor`/`bic`.
//! So no word is ever rotated on its own: a stored word `S` stands for the value `ror(S, p)`, `p` its pending
//! rotation, which this generator tracks and folds into the operand shifts. Pending rotations do not come back to
//! zero by themselves, so the last round of the loop body rotates each word once before storing it; the body is
//! `BODY` rounds, the first reading the caller's state `A` and writing a copy `E` on the stack, the next back.
//! A round is ten passes, one per half (even, odd) of each output row: load the five words π sends to the row,
//! XOR θ's `D` into each (loaded from the stack), χ, store, and XOR each result into its column's parity, held in
//! five registers, from which the next round's `D` is made. Nothing depends on data but the values: no branch, no
//! address, no instruction of variable timing (`ldr`, `str`, `stm`, `eor`, `bic`, `ror`, `mov`, `add`, `cmp` on a
//! table pointer).
//!
//! A word loaded and used by the very next instruction costs a Cortex-M33 one more cycle, so loads go in groups and
//! [`no_load_stall`] refuses a loop body in which one is left.
//!
//! Registers: r0 `A`, r1-r5 the row, r6 and lr scratch, r7 the round-constant pointer, r8-r12 the parities.
//! Frame (sp): `E` 200 bytes, `D` 40, the even parities 20, the table's end 4, padding 4: 268 bytes, under 36 of
//! saved r4-r11 and lr. The 264 bytes that held values are zeroed before the return, and so are r1-r3, r12 and lr.
use std::{env, fmt::Write as _, fs, path::PathBuf};

include!("src/tables.rs");

/// Rounds in the loop body: even (the state ends in `A`), a divisor of 24. More rounds rotate less often (34
/// `ror` per body) and take more of the 8 KB ICACHE: 2 is about 2.5 KB of code, 4 about 5 KB.
const BODY: usize = 2;

// Frame offsets.
const E: usize = 0;
const D: usize = 200;
const CE: usize = 240;
const END: usize = 260;
const WIPED: usize = 264;
const FRAME: usize = 268;

const ROW: [&str; 5] = ["r1", "r2", "r3", "r4", "r5"];
const T: &str = "r6";
const T2: &str = "lr";
const ACC: [&str; 5] = ["r8", "r9", "r10", "r11", "r12"];

macro_rules! emit {
    ($out:expr, $($arg:tt)*) => { writeln!($out, "    {}", format_args!($($arg)*)).unwrap() };
}

/// `reg` rotated right by `by` (mod 32), as a second operand.
fn ror(reg: &str, by: i32) -> String {
    match by.rem_euclid(32) {
        0 => reg.to_string(),
        n => format!("{reg}, ror #{n}"),
    }
}

/// The word of `lane`'s `half` (0 even bits, 1 odd bits), in `A` or in `E`.
fn word(in_a: bool, lane: usize, half: usize) -> String {
    match in_a {
        true => format!("[r0, #{}]", 8 * lane + 4 * half),
        false => format!("[sp, #{}]", E + 8 * lane + 4 * half),
    }
}

/// θ's `D` from the column parities: the odd ones in `ACC` with pending rotations `pc[1]`, the even ones in `ROW`
/// with `pc[0]`. `D_even[x] = C_even[x-1] ^ rol(C_odd[x+1], 1)`, `D_odd[x] = C_odd[x-1] ^ C_even[x+1]`. Returns
/// the pending rotations of the ten words it stores.
fn theta(out: &mut String, pc: &[[i32; 5]; 2]) -> [i32; 10] {
    let mut pd = [0; 10];
    for x in 0..5 {
        let (before, after) = ((x + 4) % 5, (x + 1) % 5);
        emit!(out, "eor {T}, {}, {}", ROW[before], ror(ACC[after], pc[1][after] + 31 - pc[0][before]));
        emit!(out, "str {T}, [sp, #{}]", D + 4 * x);
        pd[x] = pc[0][before];
        emit!(out, "eor {T}, {}, {}", ACC[before], ror(ROW[after], pc[0][after] - pc[1][before]));
        emit!(out, "str {T}, [sp, #{}]", D + 4 * (5 + x));
        pd[5 + x] = pc[1][before];
    }
    pd
}

/// One round, from `A` to `E` or back. `pin` and `pd` are the pending rotations of the words it reads and of
/// `D`; `normal` makes it store every word with none. Returns those of the words and of the `D` it stores.
fn round(out: &mut String, from_a: bool, pin: &[i32; 50], pd: &[i32; 10], normal: bool) -> ([i32; 50], [i32; 10]) {
    let mut pout = [0; 50];
    let mut pc = [[0; 5]; 2];
    for half in 0..2 {
        for row in 0..5 {
            // θ, ρ, π: position `at` of the row is lane `(x, y)` rotated left by ρ. Its `half` is a 32-bit
            // rotation left by `left` of that lane's half `from`.
            let mut pb = [0; 5];
            let (mut load, mut load_d, mut xor) = (vec![], vec![], vec![]);
            for at in 0..5 {
                let (x, y) = ((at + 3 * row) % 5, at);
                let lane = x + 5 * y;
                let rho = RHO[lane] as usize;
                let (from, left) = match (rho % 2, half) {
                    (0, _) => (half, rho / 2),
                    (_, 0) => (1, rho / 2 + 1),
                    _ => (0, rho / 2),
                };
                let t = [T, T2][at % 2];
                load.push(format!("ldr {}, {}", ROW[at], word(from_a, lane, from)));
                load_d.push(format!("ldr {t}, [sp, #{}]", D + 4 * (5 * from + x)));
                xor.push(format!("eor {0}, {0}, {1}", ROW[at], ror(t, pd[5 * from + x] - pin[2 * lane + from])));
                pb[at] = (pin[2 * lane + from] + 32 - left as i32) % 32;
            }
            // Two words and their `D`s, then the other three: each `eor` comes two instructions or more after its loads.
            for line in [
                &load[0], &load_d[0], &load[1], &load_d[1], &xor[0], &xor[1], //
                &load[2], &load_d[2], &load[3], &load_d[3], &load[4], &xor[2], &load_d[4], &xor[3], &xor[4],
            ] {
                emit!(out, "{line}");
            }
            // χ, ι, and the parity of the columns.
            for at in 0..5 {
                let (next, after) = ((at + 1) % 5, (at + 2) % 5);
                let lane = at + 5 * row;
                // The first row's results start the parities, in place.
                let to = if row == 0 { ACC[at] } else { T };
                if lane == 0 {
                    emit!(out, "ldr {T2}, [r7], #4");
                }
                emit!(out, "bic {T}, {}, {}", ROW[after], ror(ROW[next], pb[next] - pb[after]));
                // The result takes the pending rotation of either operand: of the one that has none, if one has.
                let mut p = if pb[after] == 0 { 0 } else { pb[at] };
                if p == pb[at] {
                    emit!(out, "eor {to}, {}, {}", ROW[at], ror(T, pb[after] - pb[at]));
                } else {
                    emit!(out, "eor {to}, {T}, {}", ror(ROW[at], pb[at] - pb[after]));
                }
                if lane == 0 {
                    emit!(out, "eor {to}, {to}, {}", ror(T2, -p));
                }
                if normal && p != 0 {
                    emit!(out, "ror {to}, {to}, #{p}");
                    p = 0;
                }
                emit!(out, "str {to}, {}", word(!from_a, lane, half));
                pout[2 * lane + half] = p;
                if row == 0 {
                    pc[half][at] = p;
                } else {
                    emit!(out, "eor {0}, {0}, {1}", ACC[at], ror(T, p - pc[half][at]));
                }
            }
        }
        if half == 0 {
            for x in 0..5 {
                emit!(out, "str {}, [sp, #{}]", ACC[x], CE + 4 * x);
            }
        }
    }
    // `theta` begins with the last of them and the second.
    for x in [4, 1, 0, 2, 3] {
        emit!(out, "ldr {}, [sp, #{}]", ROW[x], CE + 4 * x);
    }
    // The table's end, for the loop's `cmp`: `theta` leaves lr alone.
    if normal {
        emit!(out, "ldr {T2}, [sp, #{END}]");
    }
    let pd = theta(out, &pc);
    (pout, pd)
}

/// Panics if an instruction reads the register that the `ldr` just before it loaded. Knows only the forms emitted
/// here: `str` and `cmp` read every operand, the others all but the first (so no two-operand `eor r1, r6`).
fn no_load_stall(code: &str) {
    let parts = |line: &str| line.split([' ', ',', '[', ']']).filter(|p| !p.is_empty()).map(String::from).collect::<Vec<_>>();
    let lines: Vec<_> = code.lines().map(parts).collect();
    for pair in lines.windows(2) {
        let read = if matches!(pair[1][0].as_str(), "str" | "cmp") { &pair[1][1..] } else { &pair[1][2..] };
        assert!(pair[0][0] != "ldr" || !read.contains(&pair[0][1]), "a load stalls: {pair:?}");
    }
}

fn permute() -> String {
    assert!(BODY % 2 == 0 && RC.len() % BODY == 0);
    let mut out = String::new();
    let o = &mut out;
    writeln!(o, "    .pushsection .text.keccak_m33_permute,\"ax\",%progbits").unwrap();
    // The round constants, a word of even bits and a word of odd bits each, in front of the code that reads them.
    writeln!(o, "    .p2align 4\nkeccak_m33_rc:").unwrap();
    for rc in RC {
        let half = |h: u32| (0..32).fold(0u32, |w, j| w | (((rc >> (2 * j + h)) & 1) as u32) << j);
        emit!(o, ".long 0x{:08x}, 0x{:08x}", half(0), half(1));
    }
    writeln!(o, "    .p2align 4\n    .global keccak_m33_permute\n    .type keccak_m33_permute,%function").unwrap();
    writeln!(o, "    .thumb_func\nkeccak_m33_permute:").unwrap();
    emit!(o, "push {{r4-r11, lr}}");
    emit!(o, "sub sp, #{FRAME}");
    emit!(o, "adr r7, keccak_m33_rc");
    emit!(o, "add {T}, r7, #{}", 8 * RC.len());
    emit!(o, "str {T}, [sp, #{END}]");
    // The column parities of the state as given, and the first D.
    for (half, regs) in [ROW, ACC].iter().enumerate() {
        for x in 0..5 {
            emit!(o, "ldr {}, {}", regs[x], word(true, x, half));
            for y in [1, 3] {
                emit!(o, "ldr {T}, {}", word(true, x + 5 * y, half));
                emit!(o, "ldr {T2}, {}", word(true, x + 5 * (y + 1), half));
                emit!(o, "eor {0}, {0}, {T}", regs[x]);
                emit!(o, "eor {0}, {0}, {T2}", regs[x]);
            }
        }
    }
    let (mut pin, mut pd) = ([0; 50], theta(o, &[[0; 5]; 2]));
    writeln!(o, "1:").unwrap();
    let body = o.len();
    for k in 0..BODY {
        (pin, pd) = round(o, k % 2 == 0, &pin, &pd, k == BODY - 1);
    }
    assert!(pin == [0; 50] && pd == [0; 10], "the loop body must end with nothing pending");
    emit!(o, "cmp r7, {T2}");
    emit!(o, "bne 1b");
    no_load_stall(&o[body..]);
    // Zero what the frame held and the scratch registers; the saved registers are the caller's own values.
    let zeros = ["r1", "r2", "r3", "r4", "r5", "r6", "r8", "r9", "r10", "r11"];
    for reg in zeros {
        emit!(o, "movs {reg}, #0");
    }
    emit!(o, "mov r12, r1");
    emit!(o, "mov lr, r1");
    emit!(o, "mov r7, sp");
    let mut left = WIPED / 4;
    while left > 0 {
        let n = left.min(zeros.len());
        emit!(o, "stmia r7!, {{{}}}", zeros[..n].join(", "));
        left -= n;
    }
    emit!(o, "add sp, #{FRAME}");
    emit!(o, "pop {{r4-r11, pc}}");
    writeln!(o, "    .size keccak_m33_permute, . - keccak_m33_permute\n    .popsection").unwrap();
    out
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/tables.rs");
    println!("cargo:rustc-check-cfg=cfg(keccak_m33_asm)");
    if env::var("TARGET").unwrap().starts_with("thumbv8m.main") {
        let dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
        fs::write(dir.join("permute.s"), permute()).unwrap();
        println!("cargo:rustc-cfg=keccak_m33_asm");
    }
}
