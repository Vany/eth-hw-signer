//! Parse the reference vectors (ethereum/bls12-381-tests v0.1.2, copied by
//! the start script into bench/vectors; do not edit them) into Rust consts
//! the target builds in — no YAML parser on the target. The two formats are
//! tiny fixed flow mappings, parsed with find/quote primitives and asserted
//! on every field: anything unexpected fails the build instead of silently
//! mis-parsing.
//!
//! sign/*.yaml:      input: {privkey: '0x…', message: '0x…'} / output: '0x…'
//!                   (sign_case_zero_privkey.yaml: output: null — must be
//!                   refused by key validation, never signed)
//! hash_to_G2/*.yaml: input: {msg: <raw or ''>} / output: {x: '0x…,0x…',
//!                    y: '0x…,0x…'} (affine Fp2 coordinates, big-endian)
use std::{env, fs, path::Path};

struct SignCase {
    name: String,
    sk: Vec<u8>,
    msg: Vec<u8>,
    out: Option<Vec<u8>>,
}

struct G2Case {
    name: String,
    msg: Vec<u8>,
    x: [Vec<u8>; 2],
    y: [Vec<u8>; 2],
}

fn unhex(s: &str) -> Vec<u8> {
    let b = s.strip_prefix("0x").unwrap_or(s).as_bytes();
    assert!(b.len() % 2 == 0, "odd hex length in a vector");
    let nib = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("bad hex digit in a vector"),
    };
    b.chunks(2).map(|p| nib(p[0]) << 4 | nib(p[1])).collect()
}

/// value of `key: '…'` (single-quoted) anywhere in the text
fn quoted<'a>(text: &'a str, key: &str) -> &'a str {
    let i = text.find(key).unwrap_or_else(|| panic!("no {key} in vector")) + key.len();
    let rest = &text[i..];
    let a = rest.find('\'').expect("open quote") + 1;
    let b = rest[a..].find('\'').expect("close quote") + a;
    &rest[a..b]
}

/// value of `key: <raw>` up to the next '}', ',' or end-of-line (yaml flow
/// style; the a512 message is one 517-byte unquoted token)
fn raw<'a>(text: &'a str, key: &str) -> &'a str {
    let i = text.find(key).unwrap_or_else(|| panic!("no {key} in vector")) + key.len();
    let rest = &text[i..];
    let end = rest.find(['}', ',', '\n']).unwrap_or(rest.len());
    let v = rest[..end].trim();
    v.strip_prefix('\'').unwrap_or(v).strip_suffix('\'').unwrap_or(v)
}

fn parse_sign(text: &str, name: String) -> SignCase {
    let sk = unhex(quoted(text, "privkey: "));
    let msg = unhex(quoted(text, "message: "));
    let out = if text.contains("output: null") { None } else { Some(unhex(quoted(text, "output: "))) };
    assert_eq!(sk.len(), 32, "{name}: privkey not 32 bytes");
    assert_eq!(msg.len(), 32, "{name}: message not 32 bytes");
    if let Some(o) = &out {
        assert_eq!(o.len(), 96, "{name}: output not 96 bytes");
    }
    SignCase { name, sk, msg, out }
}

fn parse_g2(text: &str, name: String) -> G2Case {
    let msg = raw(text, "msg: ").as_bytes().to_vec();
    let xs = quoted(text, "x: ");
    let (x0, x1) = xs.split_once(',').unwrap_or_else(|| panic!("{name}: x not c0,c1"));
    let ys = quoted(text, "y: ");
    let (y0, y1) = ys.split_once(',').unwrap_or_else(|| panic!("{name}: y not c0,c1"));
    let x = [unhex(x0), unhex(x1)];
    let y = [unhex(y0), unhex(y1)];
    for c in x.iter().chain(y.iter()) {
        assert_eq!(c.len(), 48, "{name}: affine coordinate not 48 bytes");
    }
    G2Case { name, msg, x, y }
}

fn hex_arr(b: &[u8]) -> String {
    b.iter().map(|x| format!("0x{x:02x}")).collect::<Vec<_>>().join(", ")
}

fn main() {
    let out = Path::new(&env::var_os("OUT_DIR").unwrap()).join("vectors.rs");
    // vectors live at <repo>/bench/vectors; from bench/core that is ../vectors
    let dir = Path::new(&env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../vectors");
    let mut sign = Vec::new();
    let mut zero: Option<SignCase> = None;
    let mut g2 = Vec::new();
    for entry in fs::read_dir(dir.join("sign")).expect("bench/vectors/sign") {
        let p = entry.unwrap().path();
        let name = p.file_name().unwrap().to_str().unwrap().to_string();
        let text = fs::read_to_string(&p).unwrap();
        println!("cargo:rerun-if-changed={}", p.display());
        let case = parse_sign(&text, name);
        if case.out.is_none() {
            assert!(zero.is_none(), "more than one zero-privkey vector");
            assert!(case.sk.iter().all(|&b| b == 0), "null output but non-zero privkey");
            zero = Some(case);
        } else {
            sign.push(case);
        }
    }
    for entry in fs::read_dir(dir.join("hash_to_G2")).expect("bench/vectors/hash_to_G2") {
        let p = entry.unwrap().path();
        let name = p.file_name().unwrap().to_str().unwrap().to_string();
        let text = fs::read_to_string(&p).unwrap();
        println!("cargo:rerun-if-changed={}", p.display());
        g2.push(parse_g2(&text, name));
    }
    let zero = zero.expect("the zero-privkey sign vector");
    assert!(!sign.is_empty() && !g2.is_empty(), "no vectors parsed");
    // 9 sign cases + the zero-privkey refusal (ethereum/bls12-381-tests v0.1.2).
    assert_eq!(sign.len(), 9, "sign vector count");
    assert_eq!(g2.len(), 4, "hash_to_G2 vector count");

    let mut s = String::new();
    // (ordinary // comments: the file is include!'d, where leading //! module
    // docs are not accepted)
    s.push_str("// Generated by build.rs from bench/vectors (ethereum/bls12-381-tests\n");
    s.push_str("// v0.1.2); do not edit. Parsed fields are asserted, not trusted.\n\n");
    s.push_str("/// One sign vector: file name (for M0 FAIL lines), 32-byte secret key\n");
    s.push_str("/// (big-endian), 32-byte message, 96-byte expected compressed signature.\n");
    s.push_str("pub struct SignVector {\n    pub name: &'static str,\n    pub sk: [u8; 32],\n    pub msg: [u8; 32],\n    pub out: [u8; 96],\n}\n\n");
    s.push_str("/// Every sign vector with an output (the zero-privkey case is separate:\n");
    s.push_str("/// its key must be refused, so there is nothing to time or compare).\n");
    s.push_str(&format!("pub const SIGN: [SignVector; {}] = [\n", sign.len()));
    for c in &sign {
        s.push_str(&format!(
            "    SignVector {{ name: {:?}, sk: [{}], msg: [{}], out: [{}] }},\n",
            c.name,
            hex_arr(&c.sk),
            hex_arr(&c.msg),
            hex_arr(c.out.as_ref().unwrap())
        ));
    }
    s.push_str("];\n\n");
    s.push_str("/// The zero-privkey sign vector: the key that must be refused.\n");
    s.push_str(&format!(
        "pub const ZERO_PRIVKEY: ([u8; 32], &'static str) = ([{}], {:?});\n\n",
        hex_arr(&zero.sk),
        zero.name
    ));
    s.push_str("/// One hash_to_G2 vector: file name, message, expected affine x and y\n");
    s.push_str("/// (each [c0, c1], 48 canonical big-endian bytes per coordinate).\n");
    s.push_str("pub struct G2Vector {\n    pub name: &'static str,\n    pub msg: &'static [u8],\n    pub x: [[u8; 48]; 2],\n    pub y: [[u8; 48]; 2],\n}\n\n");
    s.push_str(&format!("pub const G2: [G2Vector; {}] = [\n", g2.len()));
    for c in &g2 {
        s.push_str(&format!(
            "    G2Vector {{ name: {:?}, msg: &{:?}, x: [[{}], [{}]], y: [[{}], [{}]] }},\n",
            c.name,
            c.msg,
            hex_arr(&c.x[0]),
            hex_arr(&c.x[1]),
            hex_arr(&c.y[0]),
            hex_arr(&c.y[1])
        ));
    }
    s.push_str("];\n");
    fs::write(out, s).unwrap();
}
