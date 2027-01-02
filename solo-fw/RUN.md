# Trying the test firmware on a board

**Test keys only, and the older design:** the sleeping copy, `recover`, `extend` and `raise` below are gone from [today's specification](../docs/specification.md). On 1 January 2027 we ran steps 2 to 14 once on a real board, and every answer was as written here ([what ran](FIRST-RUN.md)). The import from pqkeygen has run too. From step 15 on, each answer is what the code should say, not what we saw. If yours differs, please open an issue with both.

You need a WeAct STM32U585CIU6 core board with a 25 MHz crystal, `rustup`, `arm-none-eabi-objcopy`, `dfu-util`, and macOS or Linux. Two boards for the sleeping copy. The boards carry no coin cell in these steps.

## Before you flash

- **Flashing overwrites the board's firmware.** The firmware then uses 512 KB of flash for its records: pages 96 to 127 of bank 1 and pages 0 to 31 of bank 2 (`0x080C0000` to `0x0813FFFF`). After a crash or a watchdog reset it also erases and rewrites the last page, at `0x081FE000`. To keep what is there, save it first, with the board in its loader: `dfu-util -d 0483:df11 -a 0 -s 0x08000000:2097152 -U old.bin`.
- **Never write the option bytes.** In `dfu-util` they are a separate alternate setting: use only `-a 0`. Readout protection level 2 locks the chip for good.
- Use a board with factory option bytes: not locked, TrustZone off.
- Unplug every other ST board. `-d 0483:df11` matches any ST chip in its loader.
- Build for your board's crystal. With a wrong value the chip runs at the wrong speed.

To put a board into its loader: hold BOOT0, press and release NRST, release BOOT0. `dfu-util -l` then lists `[0483:df11]`.

## Build

In `solo-fw`:
```sh
(cd solo && cargo build --release --locked)                                   # the host program
(cd solo/fw && U585_HSE_HZ=25000000 cargo build --release --locked)           # the image
arm-none-eabi-objcopy -O binary solo/fw/target/thumbv8m.main-none-eabihf/release/solo-fw solo-fw.bin
export PATH=$PWD/solo/target/release:$PATH
```
Use `solo-host` and the image from the same commit. The image holds file paths of the computer it was built on, so its bytes differ between computers.

Flash it: `dfu-util -a 0 -d 0483:df11 -s 0x08000000:leave -D solo-fw.bin`. `dfu-util` may end with an error after `leave`, because the board restarts. `File downloaded successfully` is the line that counts.

Below, `P` is the board's port: `/dev/cu.usbmodem…` on macOS, `/dev/ttyACM…` on Linux. `D` is a directory that doesn't exist yet.

## One board

1. **A board that ran another image before** must be cleaned first, or its old counter or records freeze this one: flash [`chiptest`](parts/chip/RUN.md), send `CLEAN`, then `REPORT`. It should say `counter=0` and `region=blank nonblank=0 unreadable=0`. Then send `DFU` and flash this image. A new board needs none of this.
2. `solo-host --port "$P" info`: `board_state=await`, `board_id=` and 64 zeros, `keys=` empty, `image=solo-test`, `build=` and your commit, then nine `missing=` lines. Anything else: don't go on.
3. `solo-host keygen --name t1 --b 21 --slots 0..4095 --dir "$D"`: `test key t1 written`, a `pubkey`, a `vrf_root`, `range 1`. This is a public test key: anyone can make it again from its name. It takes about a minute.
4. `solo-host --port "$P" provision --board-id-from-serial --slot-ms 12000 --slots-per-epoch 32 --version 01000000`: `provisioned; board id <hex>`. The board has an identity and a fork schedule, and no key yet.
5. `solo-host --port "$P" import --key 0 --dir "$D" --ceiling 100 --fee 0x1111111111111111111111111111111111111111`: `test key t1 imported as key 0`, `ceiling 100`, `fee recipient ..`.
6. `solo-host --port "$P" status --key 0`: `phase active`, `board ready`, `35 whole tokens`, `next_leaf 1048576`.
7. `solo-host --port "$P" attest --key 0 --dir "$D" --source 1 --target 2`: `signed leaf 1048576: the signature verifies under the key's public key`.
8. The same `attest` again: the same leaf and the same `signature`. `status` shows `next_leaf 1048577`: no second leaf was spent.
9. `solo-host --port "$P" block --key 0 --dir "$D" --slot 32`: `signed leaf 1048577`, `the reveal verifies under the key's VRF root`. The block is made up, and a network would refuse it. Then its payload envelope: `solo-host --port "$P" envelope --key 0 --dir "$D"`: `signed leaf 1048578`.
10. `solo-host --port "$P" cheat --key 0 --dir "$D"`: 18 lines, each ending in `held`, then `held 18, broken 0, unclear 0`. 13 of them are attempts to get a forbidden signature; the other five are proper requests, which the board must sign. It resets the board once and waits for the port. To sign an envelope after it, sign a later block first.
11. `solo-host --port "$P" reset`: `the board reset; the port came back`. Then `status --key 0`: `next_leaf` and the marks as before.
12. Unplug the board for at least 5 minutes, because its capacitors hold the counter for a while. Plug it in, `info`: `board_state=frozen freeze=CounterLost`. That is right: without a coin cell the counter is back at 0 under records, and the board can't tell that from someone putting back old flash. If it still says `ready`, leave it unplugged for longer.
13. The way out: `wipe`, then `provision` (step 4). `import` of the old key is refused with `ActRefused`, because the board remembers that it held this key. Make another: `keygen --name t2` into a new directory `D2`, and import that.
14. `solo-host --port "$P" attest --key 0 --dir "$D2" --source 1 --target 3`: `signed leaf 1048576`. The wiped board signs again.

If the port is gone and `dfu-util -l` lists the board, it crashed or its watchdog fired, and it waits in the chip's loader. Press NRST. Don't unplug it: without a cell that freezes it after some minutes.

**`Busy` after a power cut.** A cut in the middle of a write makes the board wait before it writes again: 2 s, twice as long with each further cut, at most 600 s. `info` shows `cuts=` and `wait_ms=`. Wait for `wait_ms=0` and send the same command again. Ten minutes of power clear the count.

**`Busy` with `wait_ms=0`** means no erased part of the log is ready. The board erases one by itself after ten minutes of power, and only while the port is quiet. Leave it alone for a minute after that, then send the command again.

## A key made by pqkeygen

`pq-import` takes a trial key of [pqkeygen](https://github.com/lidofinance/pqkeygen): a short one with 2^21 to 2^26 leaves or one of full size, 2^32. It reads the keystore (ERC-8519) and the `signing_protection` file (EIP-8559), and for a full key also the two caches pqkeygen wrote beside the keystore under the same name, `.xmsscache` and `.vrfcache`. Every node of them is checked before anything is written. The directory `D` takes about 200 MB for a full key, twice the leaves times 20 bytes for a short one. **Test keys only:** the seeds go to the board in the clear, and the test board doesn't protect them. This is not the way of [today's specification](../docs/specification.md) (5.4), where an offline machine opens the keystore.

1. Make the key: `pqkeygen generate --b 21 --pruned ..` for a network of your own. 21 is the smallest height this board takes; 22 to 26 and, without `--pruned`, 32 go too. Register it with pqkeygen first if you will, and send the registration only after step 2: the board never signs one for such a key.
2. On a board with a free slot, provisioned with the slot time, the slots per epoch and the fork version of that network (the first epoch the key may sign for is worked out from them, from `--genesis-time` and from the computer's clock. **Nothing checks these values:** wrong ones can let the key sign a second time for a duty it has done elsewhere):
   ```
   solo-host --port "$P" pq-import --key 0 --keystore KEYSTORE.json --protection SIGNING_PROTECTION.json --password-file PW \
     --chain-id N --genesis-root HEX --genesis-time UNIX --registry REG --new-registry --dir "$D" --ceiling E --fee ADDRESS --trial-key
   ```
   It checks both files and the key, writes the key into `REG`, builds the key's trees, lists every leaf from its first one to the key's end as used in the protection file, and then sends the board three orders: a sleeping import, a wake-up above every epoch the key may have signed for, and the ceiling. The key signs nothing before the last one. `REG`, the registry, is one file for all your imports: `--new-registry` only the first time. Never start a second registry for a key whose import was cut, never finish a cut import by hand with `recover` and `extend`, and never erase a board to import the same key again: the leaves could be used twice.
3. If it was cut, run the same command again, without `--new-registry` if `REG` has a line by then. Keep a full key's two caches until the import is finished. A finished import is refused: if only its answer was lost, look with `status --key 0`, and then send the registration. A torn last line in `REG`, after a power cut, is named and stops every import: delete that line by hand only if it is the last one and has no line break. The command marks its leaves in the protection file with a field `solo_import`; if another program drops that field before the import is finished, the key can't be imported any more. A file `<protection file>.solo-host-..new` left beside it by a crash can be deleted.
4. From here `attest`, `block` and the rest work on `D` as above. The first vote can have the source two epochs after the current one, or later if the file lists later epochs; the command prints which.

A key that has signed duties elsewhere needs `--from-stopped-signer`: you say that the old signer is stopped for good and that the file is its last export. Nobody signs that file, so the board can't check it. **Keep no old copy of the protection file:** an old copy with another registry would give the same leaves to a second board.

## Two boards: the sleeping copy wakes

Board A has done steps 1 to 14: it holds t2 and has signed with ceiling 100. Board B is a second board with this image. Keep both powered to the end. `PA` and `PB` are their ports; `info` shows which is which by `board_id`.

15. `solo-host --port "$PB" provision --board-id-from-serial --slot-ms 12000 --slots-per-epoch 32 --version 01000000`, then `solo-host --port "$PB" import --key 0 --dir "$D2" --cold --range 2 --fee 0x1111111111111111111111111111111111111111`: `test key t2 imported as key 0, a sleeping copy`, `range 2: leaves 1398101..1747625`. Never give two boards the same range.
16. `solo-host --port "$PB" attest --key 0 --dir "$D2" --source 1 --target 4`: `the board refused: KeyInactive`. The copy signs nothing.
17. Say A is lost: leave it plugged in and send it nothing. `solo-host --port "$PB" recover --key 0 --c-max 100 --fee 0x1111111111111111111111111111111111111111`: `key 0 recovered`. 100 is the highest ceiling A ever had, so B starts above it. Then `solo-host --port "$PB" extend --key 0 --epoch 200`.
18. `attest` on B with `--source 100 --target 101`: `Slashable`. With `--source 101 --target 102`: `signed leaf 1398101`. B signs only above what A could have signed, on a leaf A doesn't have.
19. A comes back. `attest` on A with `--source 101 --target 102`: `AboveCeiling`. Never `extend` A as it is.
20. To return to A: `solo-host --port "$PA" raise --key 0 --epoch 201`, one above B's ceiling. `solo-host --port "$PB" release --dir "$D2"`. Then `extend --key 0 --epoch 300` and `attest --key 0 --dir "$D2" --source 201 --target 202` on A: `signed leaf 1048577`.

## The registration

The board signs the proof of possession only before the fork, so a board for this is provisioned with `--before-fork`, and then it signs no duty. On a board already in use: `wipe`, then
```sh
solo-host --port "$P" provision --board-id-from-serial --slot-ms 12000 --slots-per-epoch 32 --version 01000000 --before-fork
```
then `keygen` with a new name and `import`, as above. If `provision` answers `Busy`, see "`Busy` with `wait_ms=0`".

- `solo-host --port "$P" pop --key 0 --dir "$D" --chain-id 1397705807 --bls <96 hex digits> --threshold 32 --out request.bin`: `wrote request.bin`, `the request verifies under the directory's pubkey`. By our measurement of single trials the board's search takes about 7 s on average and 34 s or more in the slowest 1%. `1397705807` is a made-up chain.
- `solo-host pop-check --file request.bin --dir "$D" --chain-id 1397705807 --bls <96 hex digits> --threshold 32`: `the request matches the directory and the arguments, and the proof verifies`.

A key has four tries for its life. `status` shows how many are used. `NoOpenEntry` means the board no longer has this search, and the try is spent.
