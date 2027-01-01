//! USB serial string from the 96-bit UID (ST Get_SerialNum layout).

const HEX: &[u8; 16] = b"0123456789ABCDEF";

fn push_hex(buf: &mut [u8], val: u32, nibbles: usize) {
    for i in 0..nibbles {
        let shift = 4 * (nibbles - 1 - i);
        buf[i] = HEX[((val >> shift) & 0xf) as usize];
    }
}

/// Uppercase hex ASCII: `{:08X}{:04X}` of `(w0.wrapping_add(w2), w1 >> 16)`.
pub fn serial_from_uid(w0: u32, w1: u32, w2: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    push_hex(&mut out[0..8], w0.wrapping_add(w2), 8);
    push_hex(&mut out[8..12], w1 >> 16, 4);
    out
}