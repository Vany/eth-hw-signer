//! The computer's side of SOLO: test keys and trees, the counter search, the USB client, and the parts of the `solo-host`
//! command that the tests drive. Everything the host believes it checks itself: a signature counts only after
//! `lean_xmss::verify`, a reveal only after `lean_vrf::verify_vrf_proof`. Section numbers (§) are the SOLO design's.
#![forbid(unsafe_code)]

pub mod admin;
pub mod cheat;
pub mod duty;
pub mod keystore;
pub mod leaves;
pub mod link;
pub mod pop;
pub mod pqimport;
pub mod protection;
pub mod registry;
pub mod search;
pub mod sign;
pub mod testkey;

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes of even-length hex; `None` for an empty text, odd length or a non-digit.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    bytes.chunks_exact(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok()).collect()
}

/// Makes a file's name last through a power cut: its directory is synced. A bare file name lies in `.`.
pub(crate) fn sync_parent(path: &std::path::Path) -> std::io::Result<()> {
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    /// A test runs in the crate's directory, so this is a file beside it, named as a person types it.
    #[test]
    fn a_bare_file_name_has_a_directory_to_sync() {
        super::sync_parent(std::path::Path::new("Cargo.toml")).unwrap();
    }
}
