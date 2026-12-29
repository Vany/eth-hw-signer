//! ADC4 temperature (12-bit) vs DS13086 Table 16/17 factory cal (14-bit, scaled >> 2).

use bsp_u585::{read_cal_u14, temp_c_x10_12bit};
use core::fmt::Write;
use embassy_stm32::adc::adc4::{Resolution, SampleTime};
use embassy_stm32::adc::Adc;
use embassy_stm32::peripherals::ADC4;

// DS13086 Table 16/17 (STM32U585).
const TS_CAL1_ADDR: usize = 0x0BFA_0710;
const TS_CAL2_ADDR: usize = 0x0BFA_0742;
const VREFINT_CAL_ADDR: usize = 0x0BFA_07A5;

/// The chip's temperature in tenths of a degree C; `None` if the two calibration points are equal or the reference reads 0.
pub fn sample_temp(adc: &mut Adc<'static, ADC4>) -> Option<i32> {
    adc.set_resolution_adc4(Resolution::BITS12);
    let mut vref = adc.enable_vrefint_adc4();
    let mut ts = adc.enable_temperature_adc4();
    let smp = SampleTime::CYCLES79_5;
    let vref_raw = adc.blocking_read(&mut vref, smp);
    let ts_raw = adc.blocking_read(&mut ts, smp);
    let ts_cal1 = read_cal_u14(TS_CAL1_ADDR);
    let ts_cal2 = read_cal_u14(TS_CAL2_ADDR);
    let vrefint_cal = read_cal_u14(VREFINT_CAL_ADDR);
    temp_c_x10_12bit(
        ts_raw as u32,
        vref_raw as u32,
        ts_cal1 as u32,
        ts_cal2 as u32,
        vrefint_cal as u32,
    )
}

/// Only the temperature: the calibration values are the chip's own and would mark one board.
/// `W` may be `dyn Write`: INFO hands in the protocol's `&mut dyn Write`.
pub fn write_temp_line<W: Write + ?Sized>(out: &mut W, at: &str, c_x10: Option<i32>) {
    let _ = match c_x10 {
        Some(c) => writeln!(out, "TEMP at={at} c_x10={c}"),
        None => writeln!(out, "TEMP at={at} UNREADABLE"),
    };
}
