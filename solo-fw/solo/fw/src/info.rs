//! The text of `INFO`: `name=value` lines from the values the board gives, then the `missing=` lines word for
//! word. Pure, so the host crate tests it; nothing of the chip here.
use core::fmt::{self, Write};

use solo_api::seams::{BoardState, Freeze};

/// The image's name on `INFO`.
pub const IMAGE: &str = "solo-test";

/// What this image lacks against the design, one line each, word for word.
pub const MISSING: [&str; 9] = [
    "missing=protection: anyone with this board can read the test key, never load a real one",
    "missing=lock (this image never raises the readout protection)",
    "missing=signed update and downgrade refusal",
    "missing=admin signature (every admin command is accepted)",
    "missing=sealed import",
    "missing=key generation on the board",
    "missing=handover and receipts",
    "missing=device certificate",
    "missing=rebuilding a lost part of the public tree",
];

/// `await`, `ready`, `frozen` or `factory`.
pub fn board_state(state: BoardState) -> &'static str {
    match state {
        BoardState::AwaitProvisioning => "await",
        BoardState::Ready => "ready",
        BoardState::Frozen(_) => "frozen",
        BoardState::Factory => "factory",
    }
}

/// The `Freeze` name, or `-` on a board that isn't frozen.
pub fn freeze(state: BoardState) -> &'static str {
    match state {
        BoardState::Frozen(Freeze::CounterLost) => "CounterLost",
        BoardState::Frozen(Freeze::OldStore) => "OldStore",
        BoardState::Frozen(Freeze::StoreMissing) => "StoreMissing",
        BoardState::Frozen(Freeze::Heads) => "Heads",
        BoardState::Frozen(Freeze::Damage) => "Damage",
        BoardState::Frozen(Freeze::CounterFault) => "CounterFault",
        BoardState::Frozen(Freeze::Level) => "Level",
        _ => "-",
    }
}

/// What `INFO` says about this board, besides the constant lines.
pub struct Values<'a> {
    /// 32 bytes, printed as 64 hex digits.
    pub board_id: &'a [u8; 32],
    pub board_state: &'a str,
    pub freeze: &'a str,
    pub counter: u32,
    pub last_order: u64,
    /// The slots in use.
    pub keys: &'a [u8],
    pub stuck_segments: u8,
    pub cuts: u32,
    pub wait_ms: u64,
    pub uptime_ms: u64,
    pub serial: &'a str,
    pub build: &'a str,
    pub rdp: u8,
    /// The parts that gave nothing at boot, in their order; none when the signer was made.
    pub faults: &'a [&'a str],
}

/// Writes into a fixed buffer; `Err` when the text doesn't fit, so nothing is cut off silently.
struct Text<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        let room = self.buf.get_mut(self.len..end).ok_or(fmt::Error)?;
        room.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// The whole `INFO` text into `out`, each line ending in a newline; `None` when it doesn't fit. The longest values fit
/// into `MAX_REPLY` (frame-test).
pub fn text(out: &mut [u8], v: &Values<'_>) -> Option<usize> {
    let mut t = Text { buf: out, len: 0 };
    t.write_str("board_id=").ok()?;
    for byte in v.board_id {
        write!(t, "{byte:02x}").ok()?;
    }
    writeln!(t).ok()?;
    writeln!(t, "board_state={}\nfreeze={}\ncounter={}\nlast_order={}", v.board_state, v.freeze, v.counter, v.last_order).ok()?;
    t.write_str("keys=").ok()?;
    for (at, key) in v.keys.iter().enumerate() {
        if at > 0 {
            t.write_str(",").ok()?;
        }
        write!(t, "{key}").ok()?;
    }
    writeln!(t).ok()?;
    writeln!(
        t,
        "stuck_segments={}\ncuts={}\nwait_ms={}\nuptime_ms={}\nserial={}\nbuild={}\nimage={IMAGE}\nrdp={}",
        v.stuck_segments, v.cuts, v.wait_ms, v.uptime_ms, v.serial, v.build, v.rdp
    )
    .ok()?;
    for line in MISSING {
        writeln!(t, "{line}").ok()?;
    }
    for fault in v.faults {
        writeln!(t, "fault={fault}").ok()?;
    }
    Some(t.len)
}
