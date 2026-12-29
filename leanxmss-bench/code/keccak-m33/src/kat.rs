//! Known answers, as literals: the tests on the host and the run on the Cortex-M33 under QEMU check this build
//! against them (`tests/upstream.rs`, `qemu/`).

/// Keccak-f\[1600\] of the all-zero state (the Keccak team's `KeccakF-1600-IntermediateValues.txt`).
pub const F_ZERO: [u64; 25] = [
    0xF1258F7940E1DDE7, 0x84D5CCF933C0478A, 0xD598261EA65AA9EE, 0xBD1547306F80494D, 0x8B284E056253D057,
    0xFF97A42D7F8E6FD4, 0x90FEE5A0A44647C4, 0x8C5BDA0CD6192E76, 0xAD30A6F71B19059C, 0x30935AB7D08FFC64,
    0xEB5AA93F2317D635, 0xA9A6E6260D712103, 0x81A57C16DBCF555F, 0x43B831CD0347C826, 0x01F22F1A11A5569F,
    0x05E5635A21D9AE61, 0x64BEFEF28CC970F2, 0x613670957BC46611, 0xB87C5A554FD00ECB, 0x8C3EE88A1CCF32C8,
    0x940C7922AE3A2614, 0x1841F924A2C509E4, 0x16F53526E70465C2, 0x75F644E97F30A13B, 0xEAF1FF7B5CECA249,
];

/// Keccak-256 of the empty string and of `abc` (as Ethereum's `keccak256` gives them).
pub const EMPTY: [u8; 32] = hex(b"c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
pub const ABC: [u8; 32] = hex(b"4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");

/// Keccak-256 of the bytes 0, 1, ..., 134: every lane of a block its own, so one absorbed in a wrong place shows. Computed for this
/// test; `tests/upstream.rs` compares it with leanVM.
pub const COUNT: [u8; 32] = hex(b"cbdfd9dee5faad3818d6b06f95a219fd290b0e1706f6a82e5a595b9ce9faca62");

/// SHAKE256 of the empty string, and of 200 bytes `0xA3` (NIST's 1600-bit example), 32 bytes each.
pub const SHAKE_EMPTY: [u8; 32] = hex(b"46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
pub const SHAKE_A3: [u8; 32] = hex(b"cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d");

const fn hex(text: &[u8; 64]) -> [u8; 32] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not a hex digit"),
        }
    }
    let mut out = [0; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = nibble(text[2 * i]) << 4 | nibble(text[2 * i + 1]);
        i += 1;
    }
    out
}

/// Each answer above against this build's code; `Err` names the first that differs.
pub fn check() -> Result<(), &'static str> {
    let mut lanes = [0; 25];
    crate::keccak_f(&mut lanes);
    let mut shake = [[0; 32]; 2];
    crate::shake256(&[], &mut shake[0]);
    crate::shake256(&[&[0xA3; 150], &[0xA3; 50]], &mut shake[1]);
    let count: [u8; 135] = core::array::from_fn(|k| k as u8);
    let all = [
        (crate::hash(&count) == COUNT, "hash of 135 bytes"),
        (crate::Hasher::new().update(&count[..50]).update(&count[50..]).finalize() == COUNT, "Hasher of 135 bytes"),
        (lanes == F_ZERO, "keccak_f of zero"),
        (crate::hash(b"") == EMPTY, "hash of the empty string"),
        (crate::hash(b"abc") == ABC, "hash of abc"),
        (crate::Hasher::new().update(b"a").update(b"bc").finalize() == ABC, "Hasher of abc"),
        (shake[0] == SHAKE_EMPTY, "shake256 of the empty string"),
        (shake[1] == SHAKE_A3, "shake256 of 200 bytes"),
    ];
    match all.iter().find(|(ok, _)| !ok) {
        Some((_, name)) => Err(name),
        None => Ok(()),
    }
}
