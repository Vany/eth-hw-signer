//! The sum `R0 + c` mod 2^160: wrapped and carried; the signature verifies and carries the sum.
mod common;

use common::*;
use solo_api::*;

const ATT: [u64; 2] = [10, 11];

/// `R0 + c` by a third way: a 128-bit word and a 32-bit one, each wrapping.
fn sum(r0: &Node, c: u32) -> Node {
    let low = u128::from_be_bytes(r0[4..].try_into().expect("16 bytes")).wrapping_add(u128::from(c));
    let high = u32::from_be_bytes(r0[..4].try_into().expect("4 bytes")).wrapping_add(u32::from(low < u128::from(c)));
    let mut r = [0u8; N];
    r[..4].copy_from_slice(&high.to_be_bytes());
    r[4..].copy_from_slice(&low.to_be_bytes());
    r
}

#[test]
fn the_sum_wraps_and_carries() {
    let mut carried = [0x11; N];
    carried[N - 3..].copy_from_slice(&[0x00, 0xFF, 0xFF]);
    for r0 in [[0xFF; N], carried] {
        let mut rig = Rig::new(1);
        rig.lean.set_r0(r0);
        let signed = rig.sign(0, &body(&ATT, 1));
        assert_eq!(signed.r0, r0, "Begin answers the double's R0");
        assert!(rig.trees[0].verifies(&signed.m, &signed.signature), "{r0:02x?}");
        let r: Node = signed.signature[4..N + 4].try_into().expect("20 bytes");
        assert_eq!(r, sum(&r0, signed.c), "{r0:02x?}");
        assert_eq!(r, plus(&r0, signed.c), "{r0:02x?}");
        if r0 == [0xFF; N] {
            // Wraps: `c = 0` keeps R0, anything else lands at `c - 1`.
            let mut at = r0;
            if signed.c > 0 {
                at = [0; N];
                at[N - 4..].copy_from_slice(&(signed.c - 1).to_be_bytes());
            }
            assert_eq!(r, at);
        } else {
            // Carries out of the two 0xFF bytes into the third-to-last one, which was 0.
            let v = 0xFFFFu32 + signed.c;
            assert!(v > 0xFFFF, "the grind went past the two bytes");
            assert_eq!(&r[N - 3..], &v.to_be_bytes()[1..]);
        }
    }
}
