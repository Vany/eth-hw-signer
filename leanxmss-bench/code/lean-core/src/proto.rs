//! The wire format. A frame is `[head u8][len u16 BE][payload]`: a request's head is its command, a reply's its status
//! (0, or a [`Refusal`](crate::Refusal)). Integers are big endian.
use crate::*;

/// `INFO` -> text lines.
pub const INFO: u8 = 1;
/// `ERASE` -> total cycles u32, pages u16.
pub const ERASE: u8 = 2;
/// `BEGIN` e u32, message 40, leaf hash 20, path 640 -> R0 20, the 5 `BeginCycles`, ms since the clock started u32.
pub const BEGIN: u8 = 3;
/// `FINISH` e u32, message 40, c 3 bytes -> signature 2264, the 7 `FinishCycles`.
pub const FINISH: u8 = 4;
/// `RESET` -> empty reply, then the board restarts.
pub const RESET: u8 = 5;

pub const HEADER_LEN: usize = 3;
/// The longest request payload (`BEGIN`).
pub const REQUEST_MAX: usize = 704;
/// The longest reply payload (`FINISH`); `INFO` text is cut to it.
pub const REPLY_MAX: usize = 2292;

/// The board as the dispatcher sees it.
pub trait Device: Platform {
    fn info(&mut self, next_leaf: u32, out: &mut dyn core::fmt::Write);
    /// Erases the scratch pages: cycles and page count, `None` if it failed.
    fn erase(&mut self) -> Option<(u32, u16)>;
    /// Milliseconds since the clock started, as a `BEGIN` reply carries them.
    fn millis(&self) -> u32;
}

/// The reply to one request frame: the frame's length in `reply`, and whether the board must restart after sending it.
pub struct Handled {
    pub len: usize,
    pub reset: bool,
}

/// Answers one request. The firmware and the host's loopback both call this, so they run the same code. A request
/// of the wrong length, or an unknown one, is a bad frame. The caller sends `reply[..len]` first; a `reset` is acted
/// on only once the host has had the reply (the firmware waits 50 ms, then restarts).
pub fn handle(
    signer: &mut Signer,
    device: &mut impl Device,
    command: u8,
    payload: &[u8],
    reply: &mut [u8; HEADER_LEN + REPLY_MAX],
) -> Handled {
    let body = &mut reply[HEADER_LEN..];
    let (status, len) = match command {
        INFO if payload.is_empty() => {
            let mut text = Text { out: body, len: 0 };
            device.info(signer.next_leaf(), &mut text);
            (0, text.len)
        }
        ERASE if payload.is_empty() => match device.erase() {
            Some((cycles, pages)) => {
                body[..4].copy_from_slice(&cycles.to_be_bytes());
                body[4..6].copy_from_slice(&pages.to_be_bytes());
                (0, 6)
            }
            None => (Refusal::EraseFailed as u8, 0),
        },
        BEGIN => begin(signer, device, payload, body),
        FINISH => finish(signer, device, payload, body),
        RESET if payload.is_empty() => (0, 0),
        _ => (Refusal::BadFrame as u8, 0),
    };
    reply[0] = status;
    reply[1..HEADER_LEN].copy_from_slice(&(len as u16).to_be_bytes());
    Handled {
        len: HEADER_LEN + len,
        reset: command == RESET && status == 0,
    }
}

/// `counts`, big endian, into `body` from `at`.
fn put_counts(body: &mut [u8], at: usize, counts: &[u32]) {
    for (k, count) in counts.iter().enumerate() {
        body[at + 4 * k..at + 4 * (k + 1)].copy_from_slice(&count.to_be_bytes());
    }
}

/// The `BEGIN` reply: R0, the five cycle counts and the milliseconds, or the refusal.
fn begin(signer: &mut Signer, device: &mut impl Device, payload: &[u8], body: &mut [u8]) -> (u8, usize) {
    let Some((e, m, leaf_hash, path)) = begin_args(payload) else {
        return (Refusal::BadFrame as u8, 0);
    };
    let ms = device.millis();
    match signer.begin(device, e, &m, &leaf_hash, &path) {
        Ok((r0, cycles)) => {
            body[..20].copy_from_slice(&r0);
            let counts = [cycles.climb, cycles.commit1, cycles.r0, cycles.commit2, cycles.total, ms];
            put_counts(body, 20, &counts);
            (0, 44)
        }
        Err(refusal) => (refusal as u8, 0),
    }
}

/// `e` (4), `M` (40), the leaf hash (20) and the path (32 nodes) of a `BEGIN` payload.
fn begin_args(payload: &[u8]) -> Option<(u32, Message, Node, [Node; 32])> {
    let (e, rest) = payload.split_first_chunk::<4>()?;
    let (m, rest) = rest.split_first_chunk::<MESSAGE_LEN>()?;
    let (leaf_hash, rest) = rest.split_first_chunk::<20>()?;
    let (path, []) = rest.as_chunks::<20>() else {
        return None;
    };
    if path.len() != 32 {
        return None;
    }
    Some((u32::from_be_bytes(*e), *m, *leaf_hash, core::array::from_fn(|k| path[k])))
}

const _: () = assert!(REPLY_MAX == SIG_LEN + 7 * 4);

/// The `FINISH` reply: the signature and the seven cycle counts, or the refusal.
fn finish(signer: &mut Signer, device: &mut impl Device, payload: &[u8], body: &mut [u8]) -> (u8, usize) {
    let Some((e, m, c)) = finish_args(payload) else {
        return (Refusal::BadFrame as u8, 0);
    };
    // `body` is REPLY_MAX long here, so the split below always succeeds.
    let (signature, tail) = body.split_first_chunk_mut::<SIG_LEN>().expect("body is REPLY_MAX long");
    match signer.finish(device, e, &m, c, signature) {
        Ok(cycles) => {
            let counts = [
                cycles.check,
                cycles.commit3,
                cycles.recheck,
                cycles.starts,
                cycles.steps,
                cycles.selfcheck,
                cycles.total,
            ];
            put_counts(tail, 0, &counts);
            (0, SIG_LEN + 7 * 4)
        }
        Err(refusal) => (refusal as u8, 0),
    }
}

/// `e` (4), `M` (40) and `c` (3) of a `FINISH` payload.
fn finish_args(payload: &[u8]) -> Option<(u32, Message, u32)> {
    let (e, rest) = payload.split_first_chunk::<4>()?;
    let (m, rest) = rest.split_first_chunk::<MESSAGE_LEN>()?;
    let c: &[u8; 3] = rest.try_into().ok()?;
    Some((u32::from_be_bytes(*e), *m, u32::from_be_bytes([0, c[0], c[1], c[2]])))
}

/// Writes text into a reply's payload, dropping what does not fit.
struct Text<'a> {
    out: &'a mut [u8],
    len: usize,
}

impl core::fmt::Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let take = (self.out.len() - self.len).min(s.len());
        self.out[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
        self.len += take;
        Ok(())
    }
}

/// Writes one frame into `out` and returns its length; `None` if it does not fit.
pub fn encode(head: u8, payload: &[u8], out: &mut [u8]) -> Option<usize> {
    let len = HEADER_LEN + payload.len();
    if out.len() < len || payload.len() > usize::from(u16::MAX) {
        return None;
    }
    out[0] = head;
    out[1..HEADER_LEN].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    out[HEADER_LEN..len].copy_from_slice(payload);
    Some(len)
}

/// Collects one frame from bytes as they arrive, payload at most `N`.
pub struct FrameReader<const N: usize> {
    /// The head and the length bytes once they arrived.
    head: [u8; HEADER_LEN],
    /// The payload bytes so far.
    payload: [u8; N],
    /// Bytes of the frame held, head included; 0 when no frame is open.
    len: usize,
}

impl<const N: usize> FrameReader<N> {
    pub const fn new() -> Self {
        Self {
            head: [0; HEADER_LEN],
            payload: [0; N],
            len: 0,
        }
    }

    /// The payload length the head announces.
    fn length(&self) -> usize {
        usize::from(u16::from_be_bytes([self.head[1], self.head[2]]))
    }

    /// Takes one byte; the frame it completes, if it does. A length over `N` is `Err(BadFrame)` and drops the frame.
    pub fn push(&mut self, byte: u8) -> Result<Option<(u8, &[u8])>, Refusal> {
        let at = self.len;
        self.len += 1;
        if at < HEADER_LEN {
            self.head[at] = byte;
            if self.len < HEADER_LEN {
                return Ok(None);
            }
            if self.length() > N {
                self.len = 0;
                return Err(Refusal::BadFrame);
            }
        } else {
            self.payload[at - HEADER_LEN] = byte;
        }
        if self.len < HEADER_LEN + self.length() {
            return Ok(None);
        }
        let frame = (self.head[0], &self.payload[..self.length()]);
        self.len = 0;
        Ok(Some(frame))
    }

    /// Whether part of a frame is held.
    pub fn is_open(&self) -> bool {
        self.len != 0
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }
}
