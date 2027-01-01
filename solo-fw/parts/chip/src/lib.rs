//! `solo-chip`: the drivers the SOLO signer's store stands on, for the
//! STM32U585CIU6 board (RM0456). The flash region that reports a damaged word
//! instead of crashing ([`region`]), the rollback counter and the four
//! registers that die with it ([`backup`]), uptime from the crystal
//! ([`clock`]), random numbers ([`entropy`]), the readout protection level
//! ([`level`]). [`map`] is the pure geometry, tested on the host.
//!
//! Chip registers go through `embassy_stm32::pac`, core registers through
//! `cortex_m::peripheral`; flash is written only inside the region (see
//! `region`), never the option bytes, never a mass erase, never a bank swap.
#![no_std]

pub mod backup;
pub mod clock;
pub mod entropy;
pub mod level;
pub mod map;
pub mod region;
