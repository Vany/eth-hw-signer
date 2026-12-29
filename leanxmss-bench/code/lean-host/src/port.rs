//! The board as the host sees it: a serial port (`--port <dev>`), or for the loopback lean-core's own handler over an
//! in-process `Signer`. No serial crate: `std` on the device file, set raw with `stty` after opening. Every wait is
//! bounded; reads and writes run on their own threads, the main thread waits with `recv_timeout`.
use lean_core::proto::{self, FrameReader, REPLY_MAX};
use lean_core::{Refusal, Signer};
use std::io::{ErrorKind, Read, Write};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

/// One reply frame: its status (0, or a `Refusal`) and its payload.
#[derive(Debug)]
pub struct Reply {
    pub status: u8,
    pub payload: Vec<u8>,
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Other(String),
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::Other(why) => write!(f, "{why}"),
        }
    }
}

pub trait Port {
    /// Sends one request frame and returns the board's reply.
    fn request(&mut self, cmd: u8, payload: &[u8]) -> Result<Reply, Error>;
    /// Makes the board restart and returns once it is back.
    fn reset(&mut self) -> Result<(), Error>;
}

/// The request frame of lean-core's wire format.
fn frame(cmd: u8, payload: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; proto::HEADER_LEN + proto::REQUEST_MAX];
    let len = proto::encode(cmd, payload, &mut out).ok_or_else(|| Error::Other("the request does not fit".into()))?;
    out.truncate(len);
    Ok(out)
}

/// The reply's status as text: `ok`, or the `Refusal`'s name.
pub fn status_name(status: u8) -> String {
    use Refusal::*;
    let names = [
        (WrongLeaf, "WrongLeaf"), (WrongPath, "WrongPath"), (NoOpenEntry, "NoOpenEntry"),
        (WrongMessage, "WrongMessage"), (CounterTooLarge, "CounterTooLarge"), (NotCodeword, "NotCodeword"),
        (CommitFailed, "CommitFailed"), (SelfCheckFailed, "SelfCheckFailed"), (BadFrame, "BadFrame"),
        (EraseFailed, "EraseFailed"),
    ];
    match names.iter().find(|(r, _)| *r as u8 == status) {
        Some((_, name)) => format!("status {status} {name}"),
        None if status == 0 => "ok".to_string(),
        None => format!("status {status} unknown"),
    }
}

/// Pushes `bytes` through the frame reader and returns the first frame they complete.
fn push_frame(reader: &mut FrameReader<REPLY_MAX>, bytes: &[u8]) -> Result<Option<Reply>, Error> {
    let mut reply = None;
    for &byte in bytes {
        if let Some((status, payload)) = reader.push(byte).map_err(bad_frame)? {
            reply = reply.or_else(|| Some(Reply { status, payload: payload.to_vec() }));
        }
    }
    Ok(reply)
}

fn bad_frame(refusal: Refusal) -> Error {
    Error::Other(format!("a bad frame from the board ({})", status_name(refusal as u8)))
}

const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const PORT_TIMEOUT: Duration = Duration::from_secs(30);
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const SETTLE: Duration = Duration::from_millis(600);
const PARTIAL_FRAME: Duration = Duration::from_millis(500);
const RETRY: Duration = Duration::from_millis(100);

enum Input {
    Data(Vec<u8>),
    Gone(String),
}

struct WriteJob {
    data: Vec<u8>,
    done: mpsc::SyncSender<Result<(), std::io::Error>>,
}

/// The board at `path` (`/dev/cu.usbmodem...`). The reader thread posts what the port gives until it goes away; the
/// writer thread keeps a stalled board from blocking the run.
pub struct Serial {
    path: String,
    input: Receiver<Input>,
    jobs: mpsc::Sender<WriteJob>,
    reader: FrameReader<REPLY_MAX>,
}

fn read_loop(file: &mut std::fs::File, tx: mpsc::Sender<Input>) {
    let mut buf = [0u8; 1024];
    'reads: loop {
        let got = match file.read(&mut buf) {
            Ok(0) => Err("EOF".to_string()),
            Ok(n) => Ok(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => Err(e.to_string()),
        };
        let input = match &got {
            Ok(n) => Input::Data(buf[..*n].to_vec()),
            Err(why) => Input::Gone(why.clone()),
        };
        if tx.send(input).is_err() || got.is_err() {
            break 'reads;
        }
    }
}

fn write_loop(mut file: std::fs::File, jobs: mpsc::Receiver<WriteJob>) {
    for job in jobs {
        let _ = job.done.send(file.write_all(&job.data));
    }
}

fn open_raw(path: &str) -> Result<std::fs::File, Error> {
    let file = std::fs::OpenOptions::new().read(true).write(true).open(path)?;
    // BSD's stty names the device with -f, GNU's with -F.
    let flag = if cfg!(target_os = "macos") { "-f" } else { "-F" };
    let raw = std::process::Command::new("stty").arg(flag).arg(path).args(["raw", "-echo"]).status()?;
    if !raw.success() {
        return Err(Error::Other(format!("stty {flag} <port> raw -echo failed")));
    }
    Ok(file)
}

impl Serial {
    /// No error names the path: on macOS it holds the board's serial, and errors go into the report.
    /// Opens the port, sets it raw, waits 600 ms and discards any input (an aborted run may have left half a frame).
    pub fn open(path: &str) -> Result<Self, Error> {
        // On a thread: opening a device that is just going away may never return.
        let (tx, opened) = mpsc::channel();
        let name = path.to_string();
        thread::Builder::new().name("serial-open".into()).spawn(move || tx.send(open_raw(&name)))?;
        let file = opened
            .recv_timeout(OPEN_TIMEOUT)
            .map_err(|_| Error::Other("it did not open within 5 s".into()))??;
        let mut reader = file.try_clone()?;
        let (tx, input) = mpsc::channel();
        thread::Builder::new().name("serial-reader".into()).spawn(move || read_loop(&mut reader, tx))?;
        let (jobs, done) = mpsc::channel();
        thread::Builder::new().name("serial-writer".into()).spawn(move || write_loop(file, done))?;
        let mut port = Self { path: path.to_string(), input, jobs, reader: FrameReader::new() };
        thread::sleep(SETTLE);
        port.drain_input()?;
        Ok(port)
    }

    fn drain_input(&mut self) -> Result<(), Error> {
        loop {
            match self.input.try_recv() {
                Ok(Input::Data(_)) => {}
                Ok(Input::Gone(why)) => return Err(Error::Other(format!("the port went away: {why}"))),
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => return Err(Error::Other("the reader thread ended".into())),
            }
        }
    }

    fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        let (done, ack) = mpsc::sync_channel(1);
        let job = WriteJob { data: data.to_vec(), done };
        self.jobs.send(job).map_err(|_| Error::Other("the writer thread ended".into()))?;
        match ack.recv_timeout(WRITE_TIMEOUT) {
            Ok(result) => result.map_err(Error::Io),
            Err(_) => Err(Error::Other("the write did not end within 2 s".into())),
        }
    }

    /// The next reply frame; a frame that stops for 500 ms mid-way is an error, as on the board.
    fn read_reply(&mut self) -> Result<Reply, Error> {
        let deadline = Instant::now() + REPLY_TIMEOUT;
        loop {
            let open = self.reader.is_open();
            let wait = if open { PARTIAL_FRAME } else { deadline.saturating_duration_since(Instant::now()) };
            let bytes = match self.input.recv_timeout(wait) {
                Ok(Input::Data(bytes)) => bytes,
                Ok(Input::Gone(why)) => return Err(Error::Other(format!("the port went away: {why}"))),
                Err(RecvTimeoutError::Timeout) if open => {
                    return Err(Error::Other("the reply stopped mid-frame for 500 ms".into()))
                }
                Err(RecvTimeoutError::Timeout) => return Err(Error::Other("no reply within 10 s".into())),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(Error::Other("the reader thread ended".into()))
                }
            };
            if let Some(reply) = push_frame(&mut self.reader, &bytes)? {
                return Ok(reply);
            }
        }
    }

    /// Waits for an error or EOF on the open port: the port is gone.
    fn wait_gone(&mut self) -> Result<(), Error> {
        let deadline = Instant::now() + PORT_TIMEOUT;
        loop {
            match self.input.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(Input::Gone(_)) => return Ok(()),
                Ok(Input::Data(_)) => {}
                Err(RecvTimeoutError::Timeout) => {
                    return Err(Error::Other("the port did not go away within 30 s after RESET".into()))
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(Error::Other("the reader thread ended".into()))
                }
            }
        }
    }

    /// Waits for the port to come back and opens it. A poll: `std` has no event for a USB device appearing.
    fn wait_back(&self) -> Result<Self, Error> {
        let deadline = Instant::now() + PORT_TIMEOUT;
        loop {
            match Self::open(&self.path) {
                Ok(port) => return Ok(port),
                Err(_) if Instant::now() < deadline => thread::sleep(RETRY),
                Err(e) => return Err(e),
            }
        }
    }
}

impl Port for Serial {
    fn request(&mut self, cmd: u8, payload: &[u8]) -> Result<Reply, Error> {
        let frame = frame(cmd, payload)?;
        self.reader.clear();
        self.write(&frame)?;
        self.read_reply()
    }

    /// Judged by the port going away, not by the reply.
    fn reset(&mut self) -> Result<(), Error> {
        let frame = frame(proto::RESET, &[])?;
        self.write(&frame)?;
        self.wait_gone()?;
        // The old port's last handle: the writer thread ends with its channel, before the new port is opened.
        self.jobs = mpsc::channel().0;
        *self = self.wait_back()?;
        Ok(())
    }
}

/// The scratch range holds pages 32..=63.
const SCRATCH_PAGES: u16 = 32;
/// The loopback's nominal SYSCLK: an STM32U585's top speed. Its cycles are not a measurement.
const NOMINAL_HZ: u64 = 160_000_000;

/// The board's store and clock in RAM: every commit appends its record and reads it back as written.
struct RamDevice {
    records: Vec<[u8; lean_core::RECORD_LEN]>,
    start: Instant,
}

impl lean_core::Platform for RamDevice {
    /// Wraps at 2^32, as the board's cycle counter does.
    fn cycles(&self) -> u32 {
        (self.start.elapsed().as_nanos() * u128::from(NOMINAL_HZ) / 1_000_000_000) as u32
    }

    fn commit(&mut self, record: &[u8; lean_core::RECORD_LEN]) -> Option<[u8; lean_core::RECORD_LEN]> {
        self.records.push(*record);
        Some(*record)
    }
}

impl proto::Device for RamDevice {
    fn info(&mut self, next_leaf: u32, out: &mut dyn core::fmt::Write) {
        let _ = writeln!(
            out,
            "next_leaf={next_leaf}\nappend position={} (RAM)\nserial=loopback\nbuild=loopback\n\
             SYSCLK hz={NOMINAL_HZ} (nominal, loopback)\nTEMP not read (loopback)\ntest key, seed compiled in",
            self.records.len()
        );
    }

    fn erase(&mut self) -> Option<(u32, u16)> {
        self.records.clear();
        Some((0, SCRATCH_PAGES))
    }

    fn millis(&self) -> u32 {
        self.start.elapsed().as_millis() as u32
    }
}

/// The loopback: the same wire format and handler over an in-process `Signer`. A restart resets the signer and the
/// clock, as on the board; the records stay, as flash does.
pub struct Loopback {
    signer: Signer,
    device: RamDevice,
    reader: FrameReader<REPLY_MAX>,
    reply: [u8; proto::HEADER_LEN + REPLY_MAX],
}

impl Loopback {
    pub fn new() -> Self {
        Self {
            signer: Signer::new(),
            device: RamDevice { records: Vec::new(), start: Instant::now() },
            reader: FrameReader::new(),
            reply: [0u8; proto::HEADER_LEN + REPLY_MAX],
        }
    }
}

impl Port for Loopback {
    fn request(&mut self, cmd: u8, payload: &[u8]) -> Result<Reply, Error> {
        frame(cmd, payload)?;
        let handled = proto::handle(&mut self.signer, &mut self.device, cmd, payload, &mut self.reply);
        self.reader.clear();
        let reply = push_frame(&mut self.reader, &self.reply[..handled.len])?
            .ok_or_else(|| Error::Other("the loopback sent no reply frame".into()))?;
        if handled.reset {
            let records = std::mem::take(&mut self.device.records);
            *self = Self::new();
            self.device.records = records;
        }
        Ok(reply)
    }

    fn reset(&mut self) -> Result<(), Error> {
        self.request(proto::RESET, &[]).map(|_| ())
    }
}
