//! An append-only text file of imported keys, locked for the whole command. Nothing is skipped.
use std::fmt;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::{hex, unhex};

#[derive(Debug)]
pub enum Error {
    Bad(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Bad(m) => write!(f, "{m}"),
        }
    }
}

fn bad(m: impl Into<String>) -> Error {
    Error::Bad(m.into())
}

/// One `key` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLine {
    pub pubkey: [u8; 40],
    pub lo: u32,
    pub hi: u64,
    pub board_id: [u8; 32],
    /// Random: which import this is, also among those of one key to one board.
    pub import: [u8; 16],
    pub dir: PathBuf,
}

/// The registry, held with an exclusive lock until dropped.
pub struct Registry {
    path: PathBuf,
    file: File,
    pub keys: Vec<KeyLine>,
    pub arrived: Vec<([u8; 40], [u8; 32])>,
}

fn parse_hex40(text: &str) -> Option<[u8; 40]> {
    unhex(text).filter(|v| v.len() == 40 && text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))?.try_into().ok()
}

fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    unhex(text).filter(|v| v.len() == 32 && text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))?.try_into().ok()
}

fn parse_line(line: &str) -> Option<Parsed> {
    if let Some(rest) = line.strip_prefix("arrived ") {
        let mut words = rest.splitn(2, ' ');
        let pubkey = parse_hex40(words.next()?)?;
        let board = parse_hex32(words.next()?)?;
        if words.next().is_some() {
            return None;
        }
        return Some(Parsed::Arrived(pubkey, board));
    }
    let rest = line.strip_prefix("key ")?;
    let mut words = rest.splitn(6, ' ');
    let pubkey = parse_hex40(words.next()?)?;
    let lo: u32 = words.next()?.parse().ok()?;
    let hi: u64 = words.next()?.parse().ok()?;
    let board_id = parse_hex32(words.next()?)?;
    let import = unhex(words.next()?)?.try_into().ok()?;
    let dir = words.next()?;
    if dir.is_empty() || !Path::new(dir).is_absolute() {
        return None;
    }
    Some(Parsed::Key(KeyLine { pubkey, lo, hi, board_id, import, dir: PathBuf::from(dir) }))
}

enum Parsed {
    Key(KeyLine),
    Arrived([u8; 40], [u8; 32]),
}

fn read_all(path: &Path, file: &File) -> Result<(Vec<KeyLine>, Vec<([u8; 40], [u8; 32])>), Error> {
    let mut reader = BufReader::new(file);
    let mut keys = Vec::new();
    let mut arrived = Vec::new();
    let mut n = 0usize;
    loop {
        let mut buf = Vec::new();
        let read = reader.read_until(b'\n', &mut buf).map_err(|e| bad(format!("{}: {e}", path.display())))?;
        if read == 0 {
            break;
        }
        n += 1;
        if buf.last() != Some(&b'\n') {
            let last = String::from_utf8_lossy(&buf);
            return Err(bad(format!("{}: line {n} lacks its newline: {last}", path.display())));
        }
        buf.pop();
        let text = std::str::from_utf8(&buf).map_err(|e| bad(format!("{}: line {n}: {e}", path.display())))?;
        match parse_line(text) {
            Some(Parsed::Key(line)) => {
                if keys.iter().any(|k: &KeyLine| k.pubkey == line.pubkey) {
                    return Err(bad(format!("{}: line {n}: two key lines for one pubkey", path.display())));
                }
                keys.push(line);
            }
            Some(Parsed::Arrived(pk, id)) => arrived.push((pk, id)),
            None => return Err(bad(format!("{}: line {n} doesn't parse: {text}", path.display()))),
        }
    }
    Ok((keys, arrived))
}

impl Registry {
    /// Opens the file and takes its exclusive lock. A missing file is an error unless `new`; `new` with a file that holds
    /// anything is an error. An empty one is what a refused first run leaves.
    pub fn open(path: &Path, new: bool) -> Result<Self, Error> {
        let exists = path.exists();
        if new && exists && path.metadata().map_or(true, |m| m.len() != 0) {
            return Err(bad(format!("{} exists: --new-registry doesn't replace a registry", path.display())));
        }
        if !new && !exists {
            return Err(bad(format!("{} is missing: --new-registry makes one", path.display())));
        }
        let file = if new {
            OpenOptions::new().read(true).append(true).create(true).open(path).map_err(|e| bad(format!("{}: {e}", path.display())))?
        } else {
            OpenOptions::new().read(true).append(true).open(path).map_err(|e| bad(format!("{}: {e}", path.display())))?
        };
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(bad(format!("{}: another command holds the registry", path.display()))),
            Err(TryLockError::Error(e)) => return Err(bad(format!("{}: {e}", path.display()))),
        }
        let mut file = file;
        file.seek(SeekFrom::Start(0)).map_err(|e| bad(format!("{}: {e}", path.display())))?;
        let (keys, arrived) = read_all(path, &file)?;
        Ok(Self { path: path.to_path_buf(), file, keys, arrived })
    }

    fn append(&mut self, line: &str) -> Result<(), Error> {
        self.file.write_all(line.as_bytes()).and_then(|()| self.file.write_all(b"\n")).map_err(|e| self.io(e))?;
        self.file.sync_all().map_err(|e| self.io(e))?;
        crate::sync_parent(&self.path).map_err(|e| self.io(e))
    }

    fn io(&self, e: io::Error) -> Error {
        bad(format!("{}: {e}", self.path.display()))
    }

    pub fn key_of(&self, pubkey: &[u8; 40]) -> Option<&KeyLine> {
        self.keys.iter().find(|k| k.pubkey == *pubkey)
    }

    pub fn has_arrived(&self, pubkey: &[u8; 40], board_id: &[u8; 32]) -> bool {
        self.arrived.iter().any(|(pk, id)| pk == pubkey && id == board_id)
    }

    /// The `key` line, synced before the command goes on.
    pub fn write_key(&mut self, line: KeyLine) -> Result<(), Error> {
        if self.key_of(&line.pubkey).is_some() {
            return Err(bad("the registry already has this key"));
        }
        let dir = line.dir.to_str().filter(|d| !d.contains('\n')).ok_or_else(|| bad("the directory's name isn't UTF-8 or holds a line break"))?;
        self.append(&format!("key {} {} {} {} {} {dir}", hex(&line.pubkey), line.lo, line.hi, hex(&line.board_id), hex(&line.import)))?;
        self.keys.push(line);
        Ok(())
    }

    /// The `arrived` line, synced before the command goes on.
    pub fn write_arrived(&mut self, pubkey: &[u8; 40], board_id: &[u8; 32]) -> Result<(), Error> {
        if self.has_arrived(pubkey, board_id) {
            return Ok(());
        }
        self.append(&format!("arrived {} {}", hex(pubkey), hex(board_id)))?;
        self.arrived.push((*pubkey, *board_id));
        Ok(())
    }
}
