//! Separate check: makes the test key and vectors, and judges a transcript of board signatures, with upstream leanVM
//! only. Written apart from the firmware and its host program and shares none of our code with them; all of them use
//! the upstream crate.
//!   gen <b> <dir>      key.txt, tree.cache, vectors.txt (4 signatures)
//!   check <dir> <transcript> <board> <count> <build id>
//! A transcript is "SOURCE device <board> <build id>", then "SIG <leaf> <message hex> <signature hex>" lines.
use lean_xmss::*;
use std::fs;

const SEED: &[u8; 32] = b"bench6 TEST key - never for use!";
const FIRST_LEAF: u32 = 1 << 20;

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}
/// Test message `k`: a 32-byte pattern, then 8 zero bytes.
fn message(k: u32) -> Message {
    let mut m = [0u8; MESSAGE_LEN];
    for (i, b) in m[..32].iter_mut().enumerate() { *b = (k as u8).wrapping_mul(31).wrapping_add(7 * i as u8 + 3) }
    m[..4].copy_from_slice(&k.to_be_bytes());
    m
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("gen") => {
            let (b, dir): (u32, _) = (a[2].parse().unwrap(), &a[3]);
            fs::create_dir_all(dir).unwrap();
            let sk = LeanXmssExpandedSecretKey::pruned(SEED, b).expect("b <= 32");
            let pk = sk.public_key();
            fs::write(format!("{dir}/tree.cache"), sk.cache_to_bytes()).unwrap();
            fs::write(format!("{dir}/key.txt"), format!("b {b}\nseed {}\npk {}\n", hex(SEED), hex(&pk.to_bytes()))).unwrap();
            let first = FIRST_LEAF.min((1u32 << b) - 8);
            let mut out = String::new();
            for k in 0..4 {
                let (e, m) = (first + k, message(k));
                let s = sign(&sk, &m, e);
                assert!(verify(&pk, &m, &s));
                out += &format!("SIG {e} {} {}\n", hex(&m), hex(&s.to_bytes()));
            }
            fs::write(format!("{dir}/vectors.txt"), out).unwrap();
            println!("ok b={b} pk={}", hex(&pk.to_bytes()));
        }
        Some("check") => {
            let dir = &a[2];
            let key = fs::read_to_string(format!("{dir}/key.txt")).unwrap();
            let pk_hex = key.lines().find_map(|l| l.strip_prefix("pk ")).unwrap();
            let pk = LeanXmssPublicKey::from_bytes(&unhex(pk_hex).try_into().unwrap());
            let sk = LeanXmssExpandedSecretKey::from_cache_bytes(SEED, &pk, &fs::read(format!("{dir}/tree.cache")).unwrap())
                .expect("key and cache match");
            let (mut n, mut bad, mut leaves) = (0u32, 0u32, std::collections::BTreeMap::<u32, Message>::new());
            let (count, build): (u32, &str) = (a[5].parse().unwrap(), &a[6]);
            assert!(build.len() >= 7, "build id of 7 characters or more");
            let text = fs::read_to_string(&a[3]).unwrap();
            let mut lines = text.lines();
            let source: Vec<&str> = lines.next().unwrap_or("").split(' ').collect();
            if !(source.len() == 4 && source[..3] == ["SOURCE", "device", a[4].as_str()] && source[3].starts_with(build)) {
                bad += 1;
                println!("BAD source line: {source:?}");
            }
            for line in lines {
                let f: Vec<&str> = line.split(' ').collect();
                assert!(f.len() == 4 && f[0] == "SIG", "unknown line: {line:.40}");
                let (e, m): (u32, Message) = (f[1].parse().unwrap(), unhex(f[2]).try_into().unwrap());
                let raw: [u8; SIG_SIZE] = unhex(f[3]).try_into().expect("2264 bytes");
                let sig = LeanXmssSignature::from_bytes(&raw);
                let same = sign(&sk, &m, e).to_bytes() == raw;
                let valid = sig.leaf_index() == e && verify(&pk, &m, &sig);
                // Controls: one flipped bit in each part of the signature and in the message must be rejected.
                let control = [0, 4, 24, 24 + 1600 + 5, SIG_SIZE - 1].iter().all(|&at| {
                    let mut c = raw;
                    c[at] ^= 1;
                    !verify(&pk, &m, &LeanXmssSignature::from_bytes(&c))
                }) && { let mut c = m; c[0] ^= 1; !verify(&pk, &c, &sig) };
                // The run's own messages, one per leaf: so no leaf signs two.
                let rule = e >= FIRST_LEAF && m == message(e - FIRST_LEAF);
                leaves.insert(e, m);
                n += 1;
                if !(same && valid && control && rule) {
                    bad += 1;
                    println!("BAD leaf={e} same_as_upstream={same} valid={valid} controls_rejected={control} message_rule={rule}");
                }
            }
            println!("checked={n} expected={count} distinct_leaves={} bad={bad}", leaves.len());
            std::process::exit(if n == count && bad == 0 { 0 } else { 1 });
        }
        _ => { eprintln!("usage: gen <b> <dir> | check <dir> <transcript> <board> <count> <build id>"); std::process::exit(2) }
    }
}
