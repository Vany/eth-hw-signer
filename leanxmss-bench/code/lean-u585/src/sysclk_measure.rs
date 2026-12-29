//! Measured SYSCLK via DWT cycles vs TIM16 TI1 HSE/32 (stm32-metapac 21 TIM16 `tisel`=3).

use bsp_u585::sysclk_from_ref;
use embassy_stm32::pac::rcc::vals::Sw;
use embassy_stm32::pac::timer::vals::{CcmrInputCcs, FilterValue};
use embassy_stm32::pac::{RCC, TIM16};

const REF_DIVIDER: u32 = 32;
const HSE32_EDGES_PER_CAPTURE: u32 = 8;
const MIN_REF_COUNTS: u32 = 8_000;
const MAX_DWT_CYCLES: u32 = 120_000_000;

pub struct SysclkMeasured {
    pub hz: u32,
    pub src: &'static str,
    pub nominal_hz: u32,
    pub hse_ref_hz: u32,
}

fn sws_name(sws: Sw) -> &'static str {
    match sws {
        Sw::PLL1_R => "PLL1",
        Sw::HSI => "HSI16",
        Sw::MSIS => "MSIS",
        Sw::HSE => "HSE",
    }
}

fn drain_cc1() {
    if TIM16.sr().read().ccif(0) {
        let _ = TIM16.ccr(0).read().ccr();
        TIM16.sr().modify(|w| w.set_ccif(0, false));
    }
}

pub fn measure_sysclk(nominal_hz: u32, hse_hz: u32) -> SysclkMeasured {
    RCC.apb2enr().modify(|w| w.set_tim16en(true));
    cortex_m::asm::delay(32);
    TIM16.tisel().write_value(embassy_stm32::pac::timer::regs::Tisel1ch(3));
    TIM16.or().write_value(0x0000_0002);
    TIM16.ccmr_input(0).modify(|w| {
        w.set_ccs(0, CcmrInputCcs::TI4);
        w.set_icpsc(0, 3);
        w.set_icf(0, FilterValue::NO_FILTER);
    });
    TIM16.ccer().modify(|w| {
        w.set_ccp(0, false);
        w.set_ccnp(0, false);
        w.set_cce(0, true);
    });
    TIM16.psc().write_value(0);
    TIM16.arr().write(|w| w.set_arr(0xffff));
    TIM16.egr().write(|w| w.set_ug(true));
    TIM16.sr().write(|w| {
        w.set_uif(false);
        w.set_ccif(0, false);
        w.set_ccof(0, false);
    });

    TIM16.cr1().modify(|w| w.set_cen(true));
    // Busy-wait: align DWT window to capture edges.
    let wait_start = cortex_m::peripheral::DWT::cycle_count();
    while !TIM16.sr().read().ccif(0) {
        if cortex_m::peripheral::DWT::cycle_count().wrapping_sub(wait_start) >= MAX_DWT_CYCLES {
            panic!("SYSCLK measure: no HSE/32 capture");
        }
    }
    drain_cc1();
    let win_start = cortex_m::peripheral::DWT::cycle_count();
    let mut captures = 0u32;
    let min_caps = (MIN_REF_COUNTS + HSE32_EDGES_PER_CAPTURE - 1) / HSE32_EDGES_PER_CAPTURE;
    loop {
        if TIM16.sr().read().ccof(0) {
            panic!("SYSCLK measure: TIM16 CC1 overrun");
        }
        if TIM16.sr().read().ccif(0) {
            drain_cc1();
            captures = captures.saturating_add(1);
            if captures >= min_caps {
                break;
            }
        }
        let elapsed = cortex_m::peripheral::DWT::cycle_count().wrapping_sub(win_start);
        if elapsed >= MAX_DWT_CYCLES {
            panic!("SYSCLK measure: timeout before enough HSE/32 counts");
        }
    }
    let dwt_cycles = cortex_m::peripheral::DWT::cycle_count().wrapping_sub(win_start);
    TIM16.cr1().modify(|w| w.set_cen(false));
    let ref_counts = captures.saturating_mul(HSE32_EDGES_PER_CAPTURE);
    let hz = sysclk_from_ref(dwt_cycles, ref_counts, REF_DIVIDER, hse_hz)
        .unwrap_or_else(|| panic!("SYSCLK measure: hz arithmetic failed"));
    let src = sws_name(RCC.cfgr1().read().sws());
    SysclkMeasured {
        hz,
        src,
        nominal_hz,
        hse_ref_hz: hse_hz,
    }
}