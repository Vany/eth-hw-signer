//! Sim clock physics: true time (never goes back), a 32-bit 1 kHz counter
//! register with an oscillator rate error, USB suspend (the register stops
//! and restarts from 0 on wake). An implementation of
//! [`hal::Clock`].

use hal::Clock;

#[derive(Clone, Debug, Default)]
pub struct SimClock {
    /// True time (ms since genesis) as last told by the test.
    true_now: u64,
    /// True time at which the 32-bit 1 kHz counter register was last 0
    /// (power-on or wake from stop mode).
    reg_zero: u64,
    /// Actual rate error of this board's oscillator (ppm, within the spec).
    drift_ppm: i64,
    /// USB suspend / stop mode.
    suspended: bool,
}

impl SimClock {
    /// Simulator physics: true time now (never goes back).
    pub fn set_time(&mut self, true_ms: u64) {
        self.true_now = self.true_now.max(true_ms);
    }
    /// Simulator physics: the oscillator's actual rate error (ppm).
    pub fn set_drift_ppm(&mut self, ppm: i64) {
        self.drift_ppm = ppm;
    }
    /// USB suspend: the counter register stops; commands fail.
    pub fn suspend(&mut self) {
        self.suspended = true;
    }
    /// Wake from stop mode: the register restarts from 0 at true time now.
    pub fn wake(&mut self) {
        if self.suspended {
            self.suspended = false;
            self.reg_zero = self.true_now;
        }
    }
    /// Power transition: the register restarts from 0, the device is awake.
    pub fn power_on(&mut self) {
        self.reg_zero = self.true_now;
        self.suspended = false;
    }
}

impl Clock for SimClock {
    fn raw_counter(&self) -> u32 {
        let el = self.true_now.saturating_sub(self.reg_zero) as i128;
        (el * (1_000_000 + self.drift_ppm as i128) / 1_000_000) as u64 as u32
    }
    fn is_suspended(&self) -> bool {
        self.suspended
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_drifts_and_resets() {
        let mut c = SimClock::default();
        c.set_time(10_000);
        c.power_on();
        assert_eq!(c.raw_counter(), 0);
        c.set_time(11_000);
        assert_eq!(c.raw_counter(), 1_000);
        // The current rate error applies to the whole window since the last
        // register reset: 100 s at +50 ppm = +5 ms.
        c.set_drift_ppm(50);
        c.set_time(110_000);
        assert_eq!(c.raw_counter(), 100_005);
        // Time never goes back.
        c.set_time(11_000);
        assert_eq!(c.raw_counter(), 100_005);
    }

    #[test]
    fn wake_restarts_the_register() {
        let mut c = SimClock::default();
        c.set_time(10_000);
        c.power_on();
        c.set_time(11_000);
        c.suspend();
        assert!(c.is_suspended());
        // While suspended no command runs (the firmware refuses), so the register
        // is not read; at wake it restarts from 0 (the
        // sleep is never counted).
        c.set_time(50_000);
        c.wake();
        assert!(!c.is_suspended());
        assert_eq!(c.raw_counter(), 0, "register restarted at wake");
        c.set_time(50_010);
        assert_eq!(c.raw_counter(), 10);
    }
}
