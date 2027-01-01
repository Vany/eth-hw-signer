//! CRC-32 (IEEE, reflected: polynomial 0xEDB88320, both ends inverted): the integrity check of every record.
const POLY: u32 = 0xEDB8_8320;

/// Slicing by 4: `t[0]` is the byte table, `t[k][i]` the CRC of byte `i` followed by `k` zero bytes.
const fn tables() -> [[u32; 256]; 4] {
    let mut t = [[0u32; 256]; 4];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 0 { c >> 1 } else { POLY ^ (c >> 1) };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut k = 1;
    while k < 4 {
        let mut i = 0;
        while i < 256 {
            let p = t[k - 1][i];
            t[k][i] = (p >> 8) ^ t[0][(p & 0xFF) as usize];
            i += 1;
        }
        k += 1;
    }
    t
}

/// The CRC as it runs over parts.
pub struct Crc(u32);

impl Crc {
    pub fn new() -> Self {
        Self(!0)
    }
    pub fn update(&mut self, bytes: &[u8]) {
        static T: [[u32; 256]; 4] = tables();
        let mut c = self.0;
        // Four bytes a step: records are whole words, so the byte loop only sees the tail of an odd part.
        let mut quads = bytes.chunks_exact(4);
        for q in &mut quads {
            let x = c ^ u32::from_le_bytes([q[0], q[1], q[2], q[3]]);
            c = T[3][x as u8 as usize] ^ T[2][(x >> 8) as u8 as usize] ^ T[1][(x >> 16) as u8 as usize] ^ T[0][(x >> 24) as usize];
        }
        for &b in quads.remainder() {
            c = T[0][(c as u8 ^ b) as usize] ^ (c >> 8);
        }
        self.0 = c;
    }
    pub fn finish(&self) -> u32 {
        !self.0
    }
}

/// The CRC of `parts` concatenated; `"123456789"` gives 0xCBF43926.
pub fn crc32(parts: &[&[u8]]) -> u32 {
    let mut c = Crc::new();
    for part in parts {
        c.update(part);
    }
    c.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The check value of the standard, and the same over split parts.
    #[test]
    fn crc32_of_123456789_is_cbf43926() {
        assert_eq!(crc32(&[b"123456789"]), 0xCBF4_3926);
        assert_eq!(crc32(&[b"1234", b"", b"56789"]), 0xCBF4_3926);
        assert_eq!(crc32(&[]), 0);
        // Every split of it, so that the four-byte steps and the byte tail meet at each offset.
        for i in 0..=9 {
            assert_eq!(crc32(&[&b"123456789"[..i], &b"123456789"[i..]]), 0xCBF4_3926);
        }
    }
}
