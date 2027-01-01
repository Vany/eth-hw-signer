//! The frames of the USB wire: a reader that turns bytes into requests, and the header of a reply. Pure, so the
//! host crate tests it; its only dependency is `solo-api`.
use core::hint::black_box;

use solo_api::wire::{HEADER_LEN, MAX_PAYLOAD, MAX_REPLY};
use solo_api::Refusal;

/// A reply whole: its header and the payload room the signer or `INFO` fills.
pub const REPLY_LEN: usize = HEADER_LEN + MAX_REPLY;

/// What one byte did.
pub enum Push<'a> {
    Pending,
    /// A whole frame: its command, and its payload, which stays in the reader's buffer until the next byte.
    Frame(u8, &'a [u8]),
    /// A length above `MAX_PAYLOAD`, said once; everything is ignored until [`FrameReader::silence`].
    TooLong,
}

/// Reads one request at a time out of the bytes that come. The payload buffer is the caller's.
pub struct FrameReader<'a> {
    buf: &'a mut [u8; MAX_PAYLOAD],
    head: [u8; HEADER_LEN],
    /// Bytes of the header so far; the whole header while the payload comes, none between frames.
    head_len: usize,
    /// The payload length the header named.
    len: usize,
    /// Payload bytes so far.
    have: usize,
    ignoring: bool,
}

impl<'a> FrameReader<'a> {
    pub fn new(buf: &'a mut [u8; MAX_PAYLOAD]) -> Self {
        FrameReader { buf, head: [0; HEADER_LEN], head_len: 0, len: 0, have: 0, ignoring: false }
    }

    /// Forgets the frame being read; `ignoring` stays as it is.
    fn reset(&mut self) {
        (self.head_len, self.len, self.have) = (0, 0, 0);
    }

    pub fn push(&mut self, byte: u8) -> Push<'_> {
        if self.ignoring {
            return Push::Pending;
        }
        if self.head_len < HEADER_LEN {
            self.head[self.head_len] = byte;
            self.head_len += 1;
            if self.head_len < HEADER_LEN {
                return Push::Pending;
            }
            self.len = usize::from(u16::from_be_bytes([self.head[1], self.head[2]]));
            if self.len > MAX_PAYLOAD {
                self.ignoring = true;
                self.reset();
                return Push::TooLong;
            }
            if self.len == 0 {
                let cmd = self.head[0];
                self.reset();
                return Push::Frame(cmd, &[]);
            }
            return Push::Pending;
        }
        self.buf[self.have] = byte;
        self.have += 1;
        if self.have < self.len {
            return Push::Pending;
        }
        let cmd = self.head[0];
        let len = self.len;
        self.reset();
        Push::Frame(cmd, &self.buf[..len])
    }

    /// In a half frame, or while ignoring.
    pub fn is_open(&self) -> bool {
        self.head_len != 0 || self.ignoring
    }

    /// The payload buffer: what came so far, then what the last frame held. frame-test reads it; the image needn't.
    #[allow(dead_code)]
    pub fn buffer(&self) -> &[u8] {
        self.buf
    }

    /// Zeros the payload buffer: an `ADMIN` carries the seeds in the clear.
    pub fn wipe(&mut self) {
        self.buf.fill(0);
        black_box(self.buf.as_mut_slice());
    }

    /// 500 ms without a byte: a half frame is dropped and the buffer wiped; the ignoring ends.
    pub fn silence(&mut self) {
        self.ignoring = false;
        self.reset();
        self.wipe();
    }
}

/// The header of a reply whose payload, `Ok(len)` bytes of it, already lies in `out[HEADER_LEN..]`; or of a refusal,
/// whose payload is empty. The whole reply's length.
pub fn reply(out: &mut [u8; REPLY_LEN], result: Result<usize, Refusal>) -> usize {
    let (status, len) = match result {
        Ok(len) => (0, len),
        Err(refusal) => (refusal as u8, 0),
    };
    out[..HEADER_LEN].copy_from_slice(&[status, (len >> 8) as u8, len as u8]);
    HEADER_LEN + len
}
