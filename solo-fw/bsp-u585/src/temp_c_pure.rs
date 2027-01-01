//! U5 temperature from DS13086 Table 16/17 factory cal (14-bit ADC1 @ 3.0 V).

/// 14-bit factory word at `addr` (little-endian byte pair).
pub fn read_cal_u14(addr: usize) -> u16 {
    // SAFETY: DS13086 factory ROM; byte reads (VREFINT_CAL at an odd address).
    let lo = unsafe { core::ptr::read_volatile(addr as *const u8) };
    let hi = unsafe { core::ptr::read_volatile((addr + 1) as *const u8) };
    let raw = u16::from(lo) | (u16::from(hi) << 8);
    raw & 0x3fff
}

/// `ts_comp = ts_raw × vrefint_cal / vref_raw` (integer division).
pub fn ts_compensated(ts_raw: u32, vrefint_cal: u32, vref_raw: u32) -> Option<u32> {
    if vref_raw == 0 {
        None
    } else {
        Some(ts_raw * vrefint_cal / vref_raw)
    }
}

/// °C×10 at 12-bit ADC4 resolution: factory cal words are 14-bit → `cal >> 2`.
pub fn temp_c_x10_12bit(
    ts_raw: u32,
    vref_raw: u32,
    cal1_14: u32,
    cal2_14: u32,
    vrefint_cal_14: u32,
) -> Option<i32> {
    let vrefint_12 = vrefint_cal_14 >> 2;
    let ts_comp = ts_compensated(ts_raw, vrefint_12, vref_raw)?;
    let cal1 = cal1_14 >> 2;
    let cal2 = cal2_14 >> 2;
    temp_c_x10(ts_comp as i32, cal1 as i32, cal2 as i32)
}

/// Direct compensated sample (oracle tests; same resolution on all operands).
pub fn temp_c_x10(ts_comp: i32, cal1: i32, cal2: i32) -> Option<i32> {
    if cal1 == cal2 {
        None
    } else {
        Some(300 + (ts_comp - cal1) * 1000 / (cal2 - cal1))
    }
}