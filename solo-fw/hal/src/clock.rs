//! The board's clock: the only time the firmware sees. A free-running
//! 32-bit 1 kHz counter register (wrapped to 64 bits by the
//! caller), plus the device's power state that gates commands.

/// Read-only view of the clock hardware.
pub trait Clock {
    /// The 32-bit counter register as the firmware reads it before every
    /// command. 1 tick = 1 ms; it wraps and never jumps forward.
    fn raw_counter(&self) -> u32;
    /// USB suspend / stop mode: commands fail while suspended (the
    /// model is `SimClock::suspend`).
    fn is_suspended(&self) -> bool;
}
