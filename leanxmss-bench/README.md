# leanXMSS on an STM32U585: a measurement

This firmware makes real leanXMSS signatures on a small microcontroller board, and times them. The host computer does the long hash search; the board does everything that needs the key.

> **This is not a signer. Never use it with a real key.**
> - The key in it is a **public test key**. Its seed is in the source: `bench6 TEST key - never for use!`
> - The leaf counter is in RAM and starts again at every reset. One leaf must never sign two different messages, or one message with two different counts. After a reset this firmware does nothing to prevent that.
> - It has no rules on what may be signed, no rate limit, no sealed key and no protection against rollback. It signs any 40 bytes the host sends.

## What was measured

One STM32U585 at 160 MHz, a test key with 2^23 leaves, the search on an Apple M5 Pro laptop. A slower host takes longer.

| | Result |
|---|---|
| One signature, start to finish, median of 64 in a row | **42 ms** (38 to 71 ms) |
| of that, the board's own work | 35 ms |
| First signature after a restart, median of 3 | 57 ms once the board is up |
| Signatures in 3 s, one after another | about 68, calculated from the mean |

All 68 signatures of the run are in [`results/transcript.txt`](results/transcript.txt), the timings in [`results/report.txt`](results/report.txt), the checker's answer in [`results/judge.txt`](results/judge.txt). The 64 in a row took longer than their sum, because the host also checks each one before the next. The report calls the three parts of the run (a), (c) and (d); there is no (b). It ends with a list of what these numbers leave out. A finished signer does more work per signature.

**68 signatures, 65 leaves.** The run makes 1 signature, then 64 in a row, then resets the board 3 times and makes one signature after each reset. The leaf counter starts again at a reset, so those 3 use the first leaf again. They sign the same test message with the same count, so the signature is the same and nothing is given away. A real signer must keep its record in flash.

In the published files the board's USB serial number is replaced by the name `board-1`. The host program does this itself (`--board`), because the serial comes from the chip's unique id.

## What is here

| Directory | What it is |
|---|---|
| `code/lean-u585` | the firmware |
| `code/lean-core` | the board's side of a signature and the wire format. The firmware and the host tests run the same code |
| `code/keccak-m33` | Keccak for the Cortex-M33: our assembly, and a portable version it is tested against |
| `code/bsp-u585` | board support: clocks, USB, flash writes, watchdog, the way into the chip's own loader |
| `code/lean-host` | the host program: the search, the run, the report |
| `code/checker` | a separate program that checks a transcript |
| `key/` | the public test key and its cached tree |
| `results/` | the measured run, and the cost of one Keccak-f on this chip |

The checker shares none of our code with the firmware or the host program. All of them use the upstream [leanVM](https://github.com/leanEthereum/leanVM) library, so the check doesn't test that library itself.

## Check the signatures without a board

You need Rust (`rustup` picks the version in `rust-toolchain.toml`). Every block of commands on this page starts in this directory (`leanxmss-bench`), unless it says otherwise:

```sh
cd code/checker
cargo run --release --locked -- check ../../key ../../results/transcript.txt board-1 68 e9fed9b6dd6e
```

It should print `checked=68 expected=68 distinct_leaves=65 bad=0`. For each line it signs the same message with the upstream library and compares every byte, verifies the signature, checks that a changed copy fails, and checks that each leaf has only its own test message. This shows that the signatures are right. It can't show that a board made them: the test key is public, so anyone can make them.

To make the key files yourself instead of trusting `key/`, run `cargo run --release --locked -- gen 23 ../../mykey`. It computes 2^23 leaves and takes several minutes.

## Run the tests

```sh
cd code/lean-core && cargo test --release --locked
cd ../lean-host   && cargo test --release --locked
cd ../keccak-m33  && cargo test --release --locked
./qemu/run.sh     # the assembly on an emulated Cortex-M33; needs qemu-system-arm and perl
```

You can also do the whole run without a board. The report marks every line as not a measurement. Each run needs a new `--out` directory:

```sh
cd code/lean-host
cargo run --release --locked -- run --key ../../key --port loopback --build loopback --out /tmp/loopback
```

## Build and flash

**Read this first.**
- Flashing overwrites whatever firmware the board has. The run then erases 256 KB of flash at `0x08140000` and writes its records there. After a crash or a watchdog reset the firmware also erases and rewrites the last 8 KB page, at `0x081FE000`. To keep what is there, put the board into its loader (step 2 below) and save it first: `dfu-util -d 0483:df11 -a 0 -s 0x08000000:2097152 -U old.bin`.
- Unplug every other ST board. `-d 0483:df11` matches any ST chip in its loader.
- **Never write the option bytes.** This firmware doesn't, and nothing here needs it. In `dfu-util` they are a separate alternate setting: use only `-a 0`. Setting read protection to level 2 locks the chip for good, and no tool can undo it.
- Use a board with factory option bytes: not locked, TrustZone off (`TZEN = 0`), flash banks not swapped.
- Build for your board's crystal. With a wrong value the chip runs at the wrong speed, possibly above its 160 MHz limit. The printed clock still says 160 MHz, but the host program compares clocks and fails the run. Don't leave such an image running: use the BOOT0 button and flash again.
- Any program that can open the serial port can send the board to its loader, with the text `DFU` in one write. That is handy on a bench and wrong for a product.
- The USB ids `1209:0001` are a shared pair for testing. Don't ship a device with them.

We used a WeAct STM32U585CIU6 core board with a 25 MHz crystal, macOS, `dfu-util` and `arm-none-eabi-objcopy`. The host program should also work on Linux, but we haven't run it there with a board.

1. Build. Clone with git: a ZIP download doesn't build, because the image carries the git id of `code/`. Commit any change under `code/` first, or the host program refuses the board:

   ```sh
   cd code/lean-u585
   U585_HSE_HZ=25000000 cargo build --release --locked
   arm-none-eabi-objcopy -O binary target/thumbv8m.main-none-eabihf/release/lean-u585 lean-u585.bin
   git rev-parse --short=12 --verify HEAD:./../      # the build id
   ```

   The image holds file paths of the computer it was built on (in panic messages), so its bytes differ between computers.

2. Put the board into its loader: hold BOOT0, press and release NRST, release BOOT0. `dfu-util -l` must list `[0483:df11]` with `@Internal Flash` at alternate setting 0.

3. Flash, from `code/lean-u585`:

   ```sh
   dfu-util -d 0483:df11 -a 0 -s 0x08000000:leave -D lean-u585.bin
   ```

   `dfu-util` may end with an error after `leave`, because the board restarts. `File downloaded successfully` is the line that counts.

4. Run, from `code/lean-u585`. It takes about ten seconds, and each run needs a new `--out` directory. On macOS the port is `/dev/cu.usbmodem…`, on Linux `/dev/ttyACM…`:

   ```sh
   cd ../lean-host
   cargo run --release --locked -- run --key ../../key --port <port> --build <build id> --out ../../my-run
   cd ../checker
   cargo run --release --locked -- check ../../key ../../my-run/transcript.txt board-1 68 <build id>
   ```

If the firmware crashes, the board goes to its loader by itself, and you can flash again. If nothing answers, use BOOT0 and NRST as in step 2: the loader is in the chip's ROM and this firmware can't remove it.

## How a signature is made

1. **BEGIN.** The host sends the leaf number, the message, the leaf's hash and its path in the key's tree. The board accepts only the next leaf in its counter, checks the hash and path against its public key, writes a record to flash and reads it back. Then it computes the first randomizer, records it too, and returns it.
2. **Search.** The host counts up from that randomizer until the message hash fits the scheme's rule. This needs no secret.
3. **FINISH.** The host sends the count. The board checks it, records it, opens the one-time key, checks the finished signature against the leaf it accepted in BEGIN, and only then returns it. A second FINISH for the same leaf is refused.

The board refuses a wrong path, another message, a FINISH without a BEGIN, and a count that doesn't fit. The run tries each of these first.

## The cost of one Keccak-f

Most of the board's time goes to Keccak-f[1600]: about 21 of 35 ms. The three flash records take another 10.5 ms. One call takes **11,242 cycles** (70 µs) from flash with the instruction cache on, and 17,991 with the cache and prefetch off. Inside a signature a step of a hash chain, which is one Keccak-f and the work around it, takes 79 µs. One trial of the search would take 88 µs on the board, which is why the host does it. The figures are in [`results/keccak-cycles.txt`](results/keccak-cycles.txt) and the report. A separate benchmark program measured the first two and the trial with the same `keccak-m33` code. That program is not included here.

## Licence

Apache-2.0, see [LICENSE](LICENSE). Dependencies are listed in [THIRD-PARTY.md](THIRD-PARTY.md).
