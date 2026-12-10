# M0 bench day: STM32U585 BLS benchmark (one page)
For: whoever runs the bench, on a macOS host with Rust (target thumbv8m.main-none-eabihf), dfu-util and probe-rs installed.
Status: written before the boards arrived. Lines marked ⚠ still need a look at the real board.
**Hard rule:** neither the bench image nor any command here touches option bytes (RDP, TZEN, SECWM, WRP, NSBOOTADD). If any tool offers to change them, the answer is no: stop and report it.

## 0. Before plugging anything in (per board, 2 min)
1. Confirm the HSE crystal next to the MCU (the bigger metal can) reads 25 MHz ("25.000"); the vendor schematic says Y2 = 25 MHz and the image is built for it. Anything else ⇒ write it down and report it before flashing.
2. Check the board against ТЗ §3.2: STM32U585CIU6 marking on the chip, two crystals (HSE + small 32.768 kHz LSE), USB-C wired to the MCU, SWD pads/header, no debugger on the board. Anything different ⇒ photo, report it, stop.

## 1. Primary: USB only (ROM bootloader DFU), no probe needed
Why it works: AN2606 Rev 71 §99 (U575/585 bootloader: DFU on USB FS, PA11/PA12 = the board's USB-C; it clocks itself from HSI + HSI48 with CRS, so the crystal doesn't matter) and RM0456 Table 25 (TZEN = 0, nSWBOOT0 = 1, BOOT0 pin = 1 ⇒ boot from NSBOOTADD1, factory 0x0BF9 007F = the bootloader). Holds only while the option bytes are factory, so step 3 checks them first.
1. Build once (all boards):
```
cd bench/u585    # from the repository root
U585_HSE_HZ=25000000 cargo build --release
arm-none-eabi-objcopy -O binary target/thumbv8m.main-none-eabihf/release/bench-u585 bench-u585.bin
```
2. Enter DFU: hold BOOT0, plug the board's USB-C into the Mac (or press reset while holding BOOT0), release BOOT0. `dfu-util -l` must list an ST DFU device (expected `[0483:df11]`, alt 0 "Internal Flash"; ⚠ the ID is ST's usual one, not from AN2606). Nothing listed ⇒ redo; still nothing ⇒ backup (section 3).
3. **Option bytes, read-only, before any flashing.** In the `dfu-util -l` output find the alt named like `@Option Bytes /0x40022040/…`; its alt number is N:
   `dfu-util -a N -s 0x40022040:16 -U ob.bin && xxd -e -g4 ob.bin` (`-U` = upload = READ; never `-D` on this alt).
   Factory (RM0456 §7.9.13–16): FLASH_OPTR = 0x1FEFF8AA, NSBOOTADD0R = 0x0800007F, NSBOOTADD1R = 0x0BF9007F, SECBOOTADD0R = 0x0C00007C. All four match ⇒ go on. Anything else, or no Option Bytes alt ⇒ keep ob.bin and the `dfu-util -l` output, report them and stop; don't flash. ⚠ the alt name and the 16-byte read are untested until a board is in hand.
4. Flash: `dfu-util -a 0 -s 0x08000000:leave -D bench-u585.bin` (writes the program flash only, then starts it).
5. Unplug and replug USB-C (no BOOT0). `ls /dev/cu.usbmodem*`, `screen /dev/cu.usbmodem<N>` (the name `ls` printed), press any key: the report (section 2) prints, REV_ID read by the firmware itself; Ctrl-A K to quit.
Limit: no RTT without the probe, so a crash before USB starts shows only as no `usbmodem` device ⇒ backup (section 3). Tested with dfu-util 0.11 (Homebrew); not yet run against a board.

## 2. What a good run prints
```
M0 chip dev_id=0x482 rev_id=0x…
M0 clock sysclk_hz=160000000 hse_hz=25000000
M0 op=hash_to_g2 n=9 min=… med=… max=… cycles us=…/…/…
M0 op=scalar_mult n=9 min=… med=… max=… cycles us=…/…/…
M0 op=full_sign n=9 min=… med=… max=… cycles us=…/…/…
M0 vectors sign=9/9 hash_to_G2=4/4 zero_key=refused
M0 stack_hw_bytes=…
M0 stack_region_bytes=…
M0 heap_peak_bytes=…
M0 PASS
```
The same report comes over USB (section 1 step 5) and over RTT (section 3).

## 3. Backup: the probe (STLINK-V3MINIE over SWD, soldered wires)
Use it when no `usbmodem` device ever appears, DFU doesn't enumerate, or the option bytes aren't factory. It also gives RTT output and recovery.
Option bytes over the probe (read-only): `probe-rs read --chip STM32U585CI b32 0x40022040 4` ⇒ the same four factory values as in section 1.
### Wiring
The probe has only a 1.27 mm STDC14 socket and its STDC14↔STDC14 cable doesn't fit the board: solder wires from the probe's STDC14 pins to the board: P3 plus NRST, per UM2910 Table 4 (the table below).
The board's SWD header P3 order is 3.3V, SWDIO, SWCLK, GND (from the schematic; ⚠ check the silkscreen). NRST is not on P3: solder it from the board's NRST/reset pin as well, so `--connect-under-reset` works without rewiring.
| Board P3 pin | STLINK-V3MINIE STDC14 pin (UM2910) |
|---|---|
| SWDIO (PA13) | 4 (T_SWDIO) |
| SWCLK (PA14) | 6 (T_SWCLK) |
| GND | 5 (GND) |
| 3V3 | 3 (T_VCC: voltage sense only, the probe doesn't power the board) |
| NRST (separate wire, not on P3) | 12 (T_NRST) |
Power: the board from its USB-C into the Mac (that's also the CDC link). The probe on its own USB into the Mac.

### Commands
```
# from the repository root
probe-rs list                                   # must show one STLINK-V3 (a brand-new probe: if probe-rs refuses it, it may need a probe firmware update first)
probe-rs read --chip STM32U585CI b32 0xE0044000 1   # DBGMCU_IDCODE: write down the value
cd bench/u585
U585_HSE_HZ=25000000 cargo build --release      # 25 MHz crystal (step 0.1)
probe-rs run --chip STM32U585CI target/thumbv8m.main-none-eabihf/release/bench-u585
```
`probe-rs run` flashes, resets and prints the board's report (RTT). It takes up to about a minute. Ctrl-C when it says `M0 PASS` or `M0 FAIL`.
IDCODE: the last 3 hex digits = device (expect 482). The first 4 = revision (RM0456 DBGMCU_IDCODE): 0x2001 = rev X, 0x3001 = rev W ⇒ PSA-certified silicon; 0x3007 = rev U ⇒ not covered by either certificate. Record it either way.

## 4. If something goes wrong
- `probe-rs list` shows nothing ⇒ reseat the probe USB; try another cable.
- "Could not attach" / "target not responding" ⇒ check GND and 3V3 sense wires, then SWDIO/SWCLK swapped? Run with `--connect-under-reset` (NRST is wired).
- The board won't attach even with NRST (a bad image running) ⇒ recovery: hold BOOT0, press and release reset, release BOOT0, then flash again. Never touch option bytes to recover.
- Build says `U585_HSE_HZ` is missing/invalid ⇒ step 0.1; the value must be in Hz.
- `sysclk_hz` is not 160000000 ⇒ wrong crystal value given; rebuild with the right one.
- `M0 FAIL …` ⇒ keep the whole output and report it; don't retry blindly.
- No `usbmodem` device ⇒ USB starts only after the bench finishes (up to about a minute); still none ⇒ backup (section 3), where RTT shows what happened.
- Fallback flasher STM32CubeProgrammer is NOT installed (website download, not brew): only if probe-rs can't talk to the probe.
Per board: copy the full output into the M0 report (bench/day/REPORT-M0-template.md), with the board's number, crystal and IDCODE.
