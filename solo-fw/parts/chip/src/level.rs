//! The readout protection level the chip runs at (RM0456, OPTR.RDP):
//! read only, decoded in `map`.

use embassy_stm32::pac::FLASH;

use crate::map;

/// 0 for RDP 0xAA, 2 for 0xCC, else 1.
pub fn rdp_level() -> u8 {
    map::rdp_level(FLASH.optr().read().rdp().to_bits())
}
