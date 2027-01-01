# chiptest: the drivers on a real board

`chiptest` checks the flash, the rollback counter and its registers, and the random numbers on an STM32U585CIU6 board, and it cleans a board for the signer image. **It has not run on a board in this form yet:** every answer below is from the chip's manual or the code. Read "Before you flash" in [`RUN.md`](../../RUN.md) first.

Build it, in `solo-fw`:
```sh
cd parts/chip
U585_HSE_HZ=25000000 cargo build --release --locked
arm-none-eabi-objcopy -O binary target/thumbv8m.main-none-eabihf/release/chiptest chiptest.bin
dfu-util -a 0 -d 0483:df11 -s 0x08000000:leave -D chiptest.bin
```
An empty board starts in the chip's own loader by itself; a flashed one goes there with the `DFU` command, or with its BOOT0 button. Write main flash only, never the option bytes.

The board comes back as a USB serial device. Send one command at a time as plain text. Every answer ends with the line `END`.

1. First contact: `CLEAN` (waits, then resets), then `REPORT`:
   `counter=0`, `next=0x00000000`, `last=0x00000000`, `segments=0x00000000`, `cuts=0x00000000`, `kept=no`,
   `region=blank nonblank=0 unreadable=0`, `rdp=<level>`, `icache=0x00000005` (EN set by the image, WAYSEL from reset),
   `bdcr=0x0c008200` (LSI on and ready, RTC on, LSI selected: embassy's configuration).
2. `TEST`: `PASS 1 program read back` ... `PASS 8 reads with the instruction cache on`,
   `TEST PASS 8`. Check 5 (the chip's own ECC words) and 8 (the instruction cache) rest on the manual.
   Not shown by `TEST`: the ECC address of a damaged word of the region; a cut write may show it (`unreadable=1`
   if the address is read right, a reset if not).
3. `CLEAN` (`TEST` left the counter at 3), then `MARK`: `counter=3`, `next=0x534f4c4f`, `last=0x4c415354`, `segments=0x5345474d`, `cuts=0x43555453`, a line each, from a counter at 0.
   `RESET` (`END`, then the board restarts), then `REPORT`: the same five values, `kept=yes`.
4. Unplug, wait at least 5 minutes without a coin cell, plug in, `REPORT`: `counter=0`,
   `next=0x00000000`, `last=0x00000000`, `segments=0x00000000`, `cuts=0x00000000`, `kept=no`. The capacitors hold
   the domain for a while, so a short pull proves nothing.
5. Only after 4 was seen: `MARK`, unplug with a cell, wait the same 5 minutes, `REPORT`:
   `kept=yes` and the counter and the four registers exactly as `MARK` printed them.
6. `BUMPS`: `bumps=1000 first=<n> last=<n + 1000> cycles=<c>`: 1000 steps of the counter took `c` cycles at 160 MHz.
7. `CLEAN`: `CLEAN erased 64 pages, backup domain reset`, `END`, a reset; then `REPORT` as in 1.
