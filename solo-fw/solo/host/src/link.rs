//! The USB client: one frame out, one frame in, over a [`Port`]. The board's word is never enough: a reply counts
//! only with the length and form its command has. Section numbers (§) are the SOLO design's.
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use solo_api::seams::DutyKind;
use solo_api::wire::{self, Begun, Begin, KeyStatus, MAX_REPLY};
use solo_api::{Refusal, SIG_LEN};

/// The whole reply, header included.
const REPLY_BOUND: Duration = Duration::from_secs(10);
/// Silence that says the board finished speaking. Both silences in `resync` stay. The first: while connected, the
/// firmware drops a half-received frame only after 500 ms without a byte (`SILENCE` in fw `main.rs`), so an `INFO`
/// sent earlier could be swallowed as the rest of a frame that a killed process left half sent. The second: a reply
/// carries nothing of its request, so an old `INFO`'s answer can't be told from ours; if it came first, ours would
/// still be on its way and every later reply would be one off. Shortening needs an echo in the wire format, which is
/// the firmware's.
const QUIET: Duration = Duration::from_millis(600);
/// The longest wait for that silence before the first `INFO`.
const QUIET_BOUND: Duration = Duration::from_secs(5);
/// The whole resynchronization.
const RESYNC_BOUND: Duration = Duration::from_secs(20);

/// A byte stream to the board. `read` gives 0 when nothing came in time; an error says the port is gone.
pub trait Port {
    /// Returns within 10 s: an error once that passed without the port taking the bytes.
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()>;
    fn read(&mut self, buf: &mut [u8], within: Duration) -> io::Result<usize>;
}

#[derive(Debug)]
pub enum Error {
    /// The board refused: the class tells the caller what to do (§7.6).
    Refused(Refusal),
    Port(io::Error),
    Timeout,
    /// A success reply of another length or form than its command's, or a status that is no refusal number.
    BadReply,
    /// An earlier call went unanswered, so a late reply could be taken for the next call's: open the port again.
    Stale,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Refused(Refusal::OldOrder) => write!(f, "the board refused: OldOrder: it took an order signed later than this computer's clock (`last_order=` on INFO): set the clock, or `solo-host reset` (no unplugging: it freezes a board without a coin cell)"),
            Error::Refused(r) => write!(f, "the board refused: {r:?}"),
            Error::Port(e) => write!(f, "the port: {e}"),
            Error::Timeout => write!(f, "no whole reply within 10 s"),
            Error::BadReply => write!(f, "a reply of another length, form or status than its command's"),
            Error::Stale => write!(f, "stale: an earlier call went unanswered; open the port again"),
        }
    }
}

/// The refusal a reply's status byte names; `None` for 0 and for no refusal number.
pub fn refusal(number: u8) -> Option<Refusal> {
    match number {
        1 => Some(Refusal::BadFrame),
        2 => Some(Refusal::BadRequest),
        3 => Some(Refusal::UnknownKey),
        4 => Some(Refusal::WrongPath),
        5 => Some(Refusal::NoOpenEntry),
        6 => Some(Refusal::WrongMessage),
        7 => Some(Refusal::CounterTooBig),
        8 => Some(Refusal::BadCounter),
        9 => Some(Refusal::BeginAgain),
        10 => Some(Refusal::WrongReveal),
        16 => Some(Refusal::Slashable),
        17 => Some(Refusal::AboveCeiling),
        18 => Some(Refusal::BeforeFork),
        19 => Some(Refusal::UnknownDuty),
        20 => Some(Refusal::WrongNetwork),
        21 => Some(Refusal::LeavesUsedUp),
        22 => Some(Refusal::WrongFee),
        23 => Some(Refusal::WrongBlock),
        32 => Some(Refusal::NotProvisioned),
        33 => Some(Refusal::BoardFrozen),
        34 => Some(Refusal::KeyFrozen),
        35 => Some(Refusal::KeyInactive),
        36 => Some(Refusal::CounterWorn),
        48 => Some(Refusal::NoToken),
        49 => Some(Refusal::Busy),
        64 => Some(Refusal::CommitFailed),
        65 => Some(Refusal::SelfCheckFailed),
        66 => Some(Refusal::VaultFailed),
        80 => Some(Refusal::BadNonce),
        81 => Some(Refusal::BadAuthorization),
        82 => Some(Refusal::ActRefused),
        83 => Some(Refusal::OldOrder),
        _ => None,
    }
}

struct Reply {
    status: u8,
    payload: Vec<u8>,
}

pub struct Client<P: Port> {
    port: P,
    stale: bool,
}

impl<P: Port> Client<P> {
    /// A client that has not spoken to the board yet: stale until `resync` succeeds.
    pub fn unsynced(port: P) -> Self {
        Client { port, stale: true }
    }

    /// What `new` does: silence, `INFO`, drop replies until the board's own, silence again. Sets `stale` first; only a
    /// whole success clears it. A reply the last process left unread must not be taken for this one's (§7.5).
    pub fn resync(&mut self) -> Result<(), Error> {
        self.stale = true;
        let deadline = Instant::now() + RESYNC_BOUND;
        quiet(&mut self.port, Instant::now() + QUIET_BOUND)?;
        self.port.write_all(&[wire::INFO, 0, 0]).map_err(Error::Port)?;
        // Drop whole replies until the board's own `INFO` comes: an older one may still be on its way.
        loop {
            // A port that always has a frame ready would never time out by itself.
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            let reply = read_reply(&mut self.port, deadline)?;
            if reply.status == 0 && has_board_id(&reply.payload) {
                break;
            }
        }
        quiet(&mut self.port, deadline)?;
        self.stale = false;
        Ok(())
    }

    /// Resynchronizes before the first call, the first one of a process too (§7.5).
    pub fn new(port: P) -> Result<Self, Error> {
        let mut client = Self::unsynced(port);
        client.resync()?;
        Ok(client)
    }

    pub fn port(&self) -> &P {
        &self.port
    }

    /// One frame out, one frame in: the header first, at most `MAX_REPLY` bytes, 10 s for the whole reply.
    pub fn call(&mut self, cmd: u8, payload: &[u8]) -> Result<Vec<u8>, Error> {
        if self.stale {
            return Err(Error::Stale);
        }
        let Ok(len) = u16::try_from(payload.len()) else {
            return Err(Error::Port(io::Error::new(io::ErrorKind::InvalidInput, "payload longer than a frame")));
        };
        let mut frame = vec![cmd, (len >> 8) as u8, len as u8];
        frame.extend_from_slice(payload);
        let result = self
            .exchange(&frame)
            .and_then(|reply| well_formed(cmd, &reply.payload, payload).then(|| reply.payload).ok_or(Error::BadReply));
        if matches!(result, Err(Error::Timeout | Error::BadReply | Error::Port(_))) {
            self.stale = true;
        }
        result
    }

    fn exchange(&mut self, frame: &[u8]) -> Result<Reply, Error> {
        self.port.write_all(frame).map_err(Error::Port)?;
        let reply = read_reply(&mut self.port, Instant::now() + REPLY_BOUND)?;
        match refusal(reply.status) {
            Some(r) => Err(Error::Refused(r)),
            None if reply.status != 0 => Err(Error::BadReply),
            None => Ok(reply),
        }
    }
}

/// Reads exactly `buf.len()` bytes before `deadline`; 0 from the port means the deadline is met.
fn fill<P: Port>(port: &mut P, buf: &mut [u8], deadline: Instant) -> Result<(), Error> {
    let mut at = 0;
    while at < buf.len() {
        let n = port.read(&mut buf[at..], deadline.saturating_duration_since(Instant::now())).map_err(Error::Port)?;
        if n == 0 {
            return Err(Error::Timeout);
        }
        at += n;
    }
    Ok(())
}

fn read_reply<P: Port>(port: &mut P, deadline: Instant) -> Result<Reply, Error> {
    let mut header = [0u8; wire::HEADER_LEN];
    fill(port, &mut header, deadline)?;
    let len = u16::from_be_bytes([header[1], header[2]]) as usize;
    if len > MAX_REPLY {
        return Err(Error::BadReply);
    }
    let mut payload = vec![0; len];
    fill(port, &mut payload, deadline)?;
    Ok(Reply { status: header[0], payload })
}

/// Waits until `QUIET` passes without a byte.
fn quiet<P: Port>(port: &mut P, deadline: Instant) -> Result<(), Error> {
    let mut buf = [0u8; 1024];
    loop {
        if deadline.saturating_duration_since(Instant::now()) < QUIET {
            return Err(Error::Timeout);
        }
        if port.read(&mut buf, QUIET).map_err(Error::Port)? == 0 {
            return Ok(());
        }
    }
}

fn has_board_id(payload: &[u8]) -> bool {
    payload.split(|&b| b == b'\n').any(|line| line.starts_with(b"board_id="))
}

/// A success reply has the length and form of its command; `ADMIN`'s and `RESET`'s are empty.
fn well_formed(cmd: u8, payload: &[u8], request: &[u8]) -> bool {
    let signed = |reveal: usize| payload.len() == 1 + SIG_LEN + reveal && payload[0] == wire::SIGNED;
    match cmd {
        wire::INFO => has_board_id(payload),
        wire::KEY_STATUS => KeyStatus::read(payload).is_some(),
        wire::KEYS => wire::Keys::read(payload).is_some(),
        wire::BEGIN => match payload.first().copied() {
            Some(wire::BEGUN) => Begun::read(&payload[1..]).is_some(),
            Some(wire::SIGNED) => {
                let block = Begin::read(request).is_some_and(|b| b.kind == DutyKind::Block as u8);
                signed(if block { wire::REVEAL_LEN } else { 0 })
            }
            _ => false,
        },
        wire::FINISH => payload.first() == Some(&wire::SIGNED) && (signed(0) || signed(wire::REVEAL_LEN)),
        wire::NONCE => payload.len() == 32,
        wire::ADMIN | wire::RESET => payload.is_empty(),
        wire::POP => match payload.first().copied() {
            Some(wire::WORKING) => payload.len() == 45,
            Some(wire::SIGNED) => payload.len() == 1 + SIG_LEN,
            _ => false,
        },
        _ => false,
    }
}

/// A CDC-ACM serial port: a reader thread hands chunks to `read`, a writer thread takes each buffer and reports it
/// done, so neither side waits on the other's pace. Keep it while the port is there; dropping it leaves its reader
/// on the port.
pub struct SerialPort {
    path: PathBuf,
    dev: u64,
    ino: u64,
    rdev: u64,
    gone: Arc<AtomicBool>,
    chunks: Receiver<io::Result<Vec<u8>>>,
    pending: Vec<u8>,
    buffers: SyncSender<Vec<u8>>,
    done: Receiver<io::Result<()>>,
    /// A `write_all` timed out; the writer may still report that buffer.
    unfinished: bool,
}

/// Linux's `O_NOCTTY` on x86 and ARM. Without it a service without a terminal takes the board as its own, and an unplug
/// ends it with SIGHUP. macOS never does that on open.
const NO_CONTROLLING_TERMINAL: i32 = if cfg!(target_os = "linux") { 0o400 } else { 0 };
/// `stty`'s option that names the device: BSD's, or GNU's.
const STTY_DEVICE: &str = if cfg!(target_os = "linux") { "-F" } else { "-f" };

/// How long `reset` and `cheat` wait for the port to vanish and come back after a `RESET`.
pub const PORT_RETURN: Duration = Duration::from_secs(30);

impl SerialPort {
    /// Opens read and write, sets raw mode with the port held open, then starts the two threads. Dropping the port
    /// doesn't wait for them.
    pub fn open(path: &str) -> io::Result<Self> {
        Self::open_watched(path, || {})
    }

    /// As `open`; the reader thread calls `on_gone` once when the port is gone, after setting the flag and before
    /// sending its error.
    pub fn open_watched(path: &str, on_gone: impl FnOnce() + Send + 'static) -> io::Result<Self> {
        let held = OpenOptions::new().read(true).write(true).custom_flags(NO_CONTROLLING_TERMINAL).open(path)?;
        let meta = held.metadata()?;
        let (reader, writer) = (held.try_clone()?, held.try_clone()?);
        let raw = Command::new("/bin/stty").arg(STTY_DEVICE).arg(path).args(["raw", "-echo"]).status()?;
        if !raw.success() {
            return Err(io::Error::other("stty didn't set raw mode"));
        }
        let (chunks_tx, chunks) = sync_channel(4);
        let (buffers, buffers_rx) = sync_channel(1);
        let (done_tx, done) = sync_channel(1);
        let gone = Arc::new(AtomicBool::new(false));
        let gone_reader = gone.clone();
        thread::spawn(move || reader_loop(reader, chunks_tx, gone_reader, on_gone));
        thread::spawn(move || writer_loop(writer, buffers_rx, done_tx));
        Ok(Self {
            path: PathBuf::from(path),
            dev: meta.dev(),
            ino: meta.ino(),
            rdev: meta.rdev(),
            gone,
            chunks,
            pending: Vec::new(),
            buffers,
            done,
            unfinished: false,
        })
    }

    /// False once the reader met an error or end of file, or if the path is missing or names another node than the
    /// one held open. A writer error with a reader still blocked on a live port does not make this false.
    pub fn is_current(&self) -> bool {
        if self.gone.load(Ordering::SeqCst) {
            return false;
        }
        match fs_metadata(&self.path) {
            Some((dev, ino, rdev)) => dev == self.dev && ino == self.ino && rdev == self.rdev,
            None => false,
        }
    }
}

fn fs_metadata(path: &Path) -> Option<(u64, u64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino(), meta.rdev()))
}

impl Port for SerialPort {
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        let deadline = Instant::now() + REPLY_BOUND;
        if self.unfinished {
            let waited = deadline.saturating_duration_since(Instant::now());
            match self.done.recv_timeout(waited) {
                Ok(_) => self.unfinished = false,
                Err(_) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "the port didn't take the bytes within 10 s"));
                }
            }
        }
        loop {
            match self.buffers.try_send(bytes.to_vec()) {
                Ok(()) => break,
                Err(TrySendError::Full(_)) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Err(TrySendError::Full(_)) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "the port took no buffer within 10 s"))
                }
                Err(TrySendError::Disconnected(_)) => {
                    return Err(io::Error::new(io::ErrorKind::NotConnected, "the port's writer is gone"))
                }
            }
        }
        let waited = deadline.saturating_duration_since(Instant::now());
        match self.done.recv_timeout(waited) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(io::Error::new(io::ErrorKind::NotConnected, e)),
            Err(_) => {
                self.unfinished = true;
                Err(io::Error::new(io::ErrorKind::TimedOut, "the port didn't take the bytes within 10 s"))
            }
        }
    }

    fn read(&mut self, buf: &mut [u8], within: Duration) -> io::Result<usize> {
        if self.pending.is_empty() {
            match self.chunks.recv_timeout(within) {
                Ok(Ok(chunk)) => self.pending = chunk,
                Ok(Err(e)) => return Err(e),
                Err(RecvTimeoutError::Timeout) => return Ok(0),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::new(io::ErrorKind::NotConnected, "the port's reader is gone"))
                }
            }
        }
        let n = self.pending.len().min(buf.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Ok(n)
    }
}

/// Until the port is gone: every chunk as it came, then the error that says so.
fn reader_loop(mut file: File, chunks: SyncSender<io::Result<Vec<u8>>>, gone: Arc<AtomicBool>, on_gone: impl FnOnce() + Send) {
    let mut buf = [0u8; 4096];
    loop {
        let chunk = match file.read(&mut buf) {
            Ok(0) => Err(io::Error::new(io::ErrorKind::NotConnected, "the port closed")),
            Ok(n) => Ok(buf[..n].to_vec()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => Err(e),
        };
        if chunk.is_err() {
            gone.store(true, Ordering::SeqCst);
            on_gone();
            // Nobody may be left to read it.
            let _ = chunks.send(chunk);
            return;
        }
        if chunks.send(chunk).is_err() {
            return;
        }
    }
}

/// Writes each buffer the port took, then reports it done.
fn writer_loop(mut file: File, buffers: Receiver<Vec<u8>>, done: SyncSender<io::Result<()>>) {
    while let Ok(bytes) = buffers.recv() {
        let result = file.write_all(&bytes).and_then(|()| file.flush());
        if done.send(result).is_err() {
            return;
        }
    }
}

/// Waits up to `within` for the port at `path` to vanish and come back, as after `RESET`; the error says which
/// didn't happen.
pub fn wait_for_port(path: &str, within: Duration) -> io::Result<()> {
    let deadline = Instant::now() + within;
    let (mut vanished, mut back) = (false, false);
    while !(vanished && back) {
        if Instant::now() >= deadline {
            let what = if vanished { "come back" } else { "vanish" };
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("the port didn't {what} within {within:?}")));
        }
        let exists = Path::new(path).exists();
        vanished |= !exists;
        back |= vanished && exists;
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    /// The reader says that the port is gone before anybody asks it for bytes, even when its channel is full.
    #[test]
    fn the_reader_flags_a_lost_port_with_its_channel_full() {
        let (ours, mut board) = UnixStream::pair().unwrap();
        let (tx, chunks) = sync_channel(1);
        let gone = Arc::new(AtomicBool::new(false));
        let (called_tx, called) = sync_channel(4);
        let flag = gone.clone();
        thread::spawn(move || {
            let seen = flag.clone();
            reader_loop(File::from(OwnedFd::from(ours)), tx, flag, move || called_tx.send(seen.load(Ordering::SeqCst)).unwrap());
        });
        board.write_all(b"late").unwrap();
        drop(board);
        assert_eq!(called.recv_timeout(Duration::from_secs(10)), Ok(true), "the flag is set before the call");
        assert!(gone.load(Ordering::SeqCst));
        assert_eq!(chunks.recv().unwrap().unwrap(), b"late");
        assert!(chunks.recv().unwrap().is_err());
        assert!(called.recv().is_err(), "called once");
    }

    /// The report of a buffer that timed out isn't taken for the next one's.
    #[test]
    fn a_late_writer_report_belongs_to_its_own_buffer() {
        let (_chunks_tx, chunks) = sync_channel(1);
        let (buffers, buffers_rx) = sync_channel::<Vec<u8>>(1);
        let (done_tx, done) = sync_channel(1);
        let mut port = SerialPort {
            path: PathBuf::new(),
            dev: 0,
            ino: 0,
            rdev: 0,
            gone: Arc::new(AtomicBool::new(false)),
            chunks,
            pending: Vec::new(),
            buffers,
            done,
            unfinished: true,
        };
        // The old buffer went out after all; the next one fails.
        done_tx.send(Ok(())).unwrap();
        thread::spawn(move || {
            buffers_rx.recv().unwrap();
            done_tx.send(Err(io::Error::other("no"))).unwrap();
        });
        assert!(port.write_all(b"next").is_err(), "the old success isn't this buffer's");
        assert!(!port.unfinished);
    }
}
