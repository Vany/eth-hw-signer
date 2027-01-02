//! Which leaves an imported key signs at. This is the only place that decides that. ERC-8570's leaves by epoch
//! would replace exactly this, together with the firmware's rule.
use std::fmt;

use solo_api::records::LeafRange;
use solo_api::GENERAL_START;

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

/// `lo` is the higher of `GENERAL_START` and one above the highest used leaf below `2^b`; `hi` is `2^b`.
/// For height 32, `hi` is `min(lo + window_leaves, 2^32)`: the board's range is what the host has a tree for.
/// At least 1024 leaves must remain. A listed leaf at or above `2^b` is an error: the key has no such leaf.
pub fn choose(used: &[(u32, u32)], b: u8, window_leaves: u64) -> Result<LeafRange, Error> {
    if b > 32 {
        return Err(Error::Bad(format!("b {b} is above 32")));
    }
    let end = 1u64 << b;
    let mut highest: Option<u32> = None;
    for &(first, last) in used {
        if u64::from(last) >= end || u64::from(first) >= end {
            return Err(Error::Bad(format!("the protection file lists leaf {last} which a key of height {b} doesn't have")));
        }
        highest = Some(highest.map_or(last, |h| h.max(last)));
    }
    let above = highest.map(|h| u64::from(h) + 1).unwrap_or(0);
    let lo = u64::from(GENERAL_START).max(above);
    if lo >= end || end - lo < 1024 {
        return Err(Error::Bad("fewer than 1024 leaves are left".into()));
    }
    let hi = if b == 32 { lo.saturating_add(window_leaves).min(end) } else { end };
    if hi - lo < 1024 {
        return Err(Error::Bad("fewer than 1024 leaves are left".into()));
    }
    let lo = u32::try_from(lo).map_err(|_| Error::Bad("the first leaf doesn't fit 32 bits".into()))?;
    Ok(LeafRange { lo, hi })
}
