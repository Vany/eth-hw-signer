//! Measuring firmware for the STM32U585CIU6 board: thin over lean-core. The host sends BEGIN and FINISH frames over
//! USB CDC, `proto::handle` runs the signer against the scratch pages ([`store`]), and every reply is written with
//! a 2 s timeout, so a host that stops reading never blocks the loop.
#![no_std]
#![no_main]

mod cache_common;
mod store;
mod sysclk_measure;
mod temp_sample;

use bsp_u585::CdcAcm;
use embassy_executor::{main, task, Spawner};
use embassy_time::{Duration, Timer, with_timeout};
use lean_core::proto::{self, FrameReader, HEADER_LEN, REQUEST_MAX, REPLY_MAX};
use lean_core::{Refusal, Signer};

/// Without data this long, a partial frame is dropped.
const FRAME_IDLE: Duration = Duration::from_millis(500);
/// Every USB write gets this long: a host that stops reading must not block the loop.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// RESET: the reply is sent, then this long, so the host has it, then the software reset.
const RESET_DELAY: Duration = Duration::from_millis(50);

// No watchdog kick between the BEGIN / FINISH phases: measured, the longest phase, FINISH's 160 chain
// steps, is about 13 ms and a commit about 3.5 ms.
// No phase comes near 1 s against the ~4 s IWDG, which the BSP's 500 ms task kicks whenever the loop awaits.

// The protocol state and its buffers, as statics in RAM; only the main task touches them.
static mut SIGNER: Option<Signer> = None;
static mut READER: FrameReader<REQUEST_MAX> = FrameReader::new();
static mut REPLY: [u8; HEADER_LEN + REPLY_MAX] = [0; HEADER_LEN + REPLY_MAX];

#[task]
async fn usb_run(mut device: bsp_u585::UsbDevice) {
    device.run().await
}

#[main]
async fn main(spawner: Spawner) {
    // Boot order: boot gate, watchdog, clocks. This image writes flash only in the scratch pages, and in the last page
    // after a fault (bsp_u585::boot_gate).
    bsp_u585::start_systick();
    bsp_u585::boot_gate();
    bsp_u585::breadcrumb_with(|bc| {
        bc.stage = 1;
        bc.boots = bc.boots.saturating_add(1);
    });
    bsp_u585::iwdg_task::start_iwdg_before_measure();
    let board = bsp_u585::init();
    let idcode = board.idcode();
    let sysclk_hz = board.sysclk_hz();
    let device = store::Store::new(board.adc, sysclk_hz, bsp_u585::HSE_HZ, idcode);
    // ICACHE 2-way + PRFTEN on, then USB at once. SYSCLK is measured on INFO, not here.
    cache_common::icache_on();
    cache_common::set_prften(true);
    spawner.spawn(usb_run(board.usb)).expect("spawn usb task");
    spawner.spawn(bsp_u585::iwdg_task::iwdg_kick()).expect("spawn iwdg task");
    bsp_u585::breadcrumb_with(|bc| bc.stage = 4);
    serve(board.cdc, device).await
}

/// The USB loop: one frame in, one reply out, until a RESET or DFU.
async fn serve(mut cdc: CdcAcm, mut device: store::Store) {
    // SAFETY: `serve` runs once, in the main task, which is the only user of these three.
    let (signer, reader, reply) = unsafe {
        (
            &mut *(&raw mut SIGNER),
            &mut *(&raw mut READER),
            &mut *(&raw mut REPLY),
        )
    };
    let signer = signer.get_or_insert_with(Signer::new);
    let mut packet = [0u8; 64];
    loop {
        let n = match with_timeout(FRAME_IDLE, cdc.read_packet(&mut packet)).await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => {
                reader.clear();
                cdc.wait_connection().await;
                continue;
            }
            // FRAME_IDLE without data: a partial frame is dropped (the timer is the only "nothing came" event).
            Err(_) => {
                reader.clear();
                continue;
            }
        };
        if !reader.is_open() && is_dfu_line(&packet[..n]) {
            bsp_u585::reset_to_system_dfu();
        }
        let mut reset = false;
        for &byte in &packet[..n] {
            match reader.push(byte) {
                Ok(Some((command, payload))) => {
                    let handled = proto::handle(signer, &mut device, command, payload, reply);
                    reset |= handled.reset;
                    send(&mut cdc, &reply[..handled.len]).await;
                }
                Ok(None) => {}
                // A frame too long: the reader dropped it; the host hears why.
                Err(_) => {
                    if let Some(len) = proto::encode(Refusal::BadFrame as u8, &[], reply) {
                        send(&mut cdc, &reply[..len]).await;
                    }
                }
            }
        }
        if reset {
            Timer::after(RESET_DELAY).await;
            cortex_m::peripheral::SCB::sys_reset();
        }
    }
}

/// One reply in USB packets, each write bounded by WRITE_TIMEOUT. A write that fails or times out ends the reply
/// (the rest is dropped): the host lost it, the loop goes on.
async fn send(cdc: &mut CdcAcm, frame: &[u8]) {
    let max = cdc.max_packet_size() as usize;
    for part in frame.chunks(max) {
        if !matches!(with_timeout(WRITE_TIMEOUT, cdc.write_packet(part)).await, Ok(Ok(()))) {
            return;
        }
    }
    // A frame that fills its last packet needs an empty one after it, or the host's driver may hold it back.
    if frame.len() % max == 0 {
        let _ = with_timeout(WRITE_TIMEOUT, cdc.write_packet(&[])).await;
    }
}

fn is_dfu_line(buf: &[u8]) -> bool {
    let mut end = buf.len();
    while end > 0 && (buf[end - 1] == b'\n' || buf[end - 1] == b'\r') {
        end -= 1;
    }
    buf[..end] == b"DFU"[..]
}
