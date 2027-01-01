//! Pure flash helpers (host-testable); the NSSR mask.

/// NSSR: clear EOP, OPERR, PROGERR, WRPERR, PGAERR, SIZERR, PGSERR, OPTWERR (write 1).
pub const NSSR_ERROR_CLEAR_MASK: u32 = 0x0000_20FB;

/// Quad-word program address must be 16-byte aligned.
pub fn quadword_addr_ok(addr: usize) -> bool {
    addr % 16 == 0
}