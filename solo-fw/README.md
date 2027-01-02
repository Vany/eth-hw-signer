# solo-fw: the SOLO test firmware

The firmware of our leanXMSS signer for the STM32U585, as far as it is written, with its host program and tests.

**It follows our older design,** with a sleeping copy on a second board. A `§` with a number, here and in the code, is a section of the [specification as of 1 January 2027](https://github.com/Vany/eth-hw-signer/blob/033faa5410e82bb1f12a6ba21d90cbce14ad309b/docs/specification.md). The [specification of today](../docs/specification.md) describes a new design, which no firmware follows yet; [`KNOWN-GAPS.md`](KNOWN-GAPS.md) lists the differences.

> **Test keys only. Never load a real validator key.**
> - **It has run on one real board,** on 1 and 2 January 2027: the [first run](FIRST-RUN.md), then a local network with a patched Teku, also with keys made by pqkeygen, then a full-size key without a network. Power was never cut there in the middle of a write. All its other tests ran on a computer, on a software model of the board's flash, counter and registers.
> - **It doesn't protect the key.** The seed is stored with a stand-in for sealing that anyone who reads the flash can undo.
> - **Everyone is the admin.** It checks no signature on admin commands: any program that can open the USB port can import, wipe or recover keys.
> - It never locks the chip.
>
> [`KNOWN-GAPS.md`](KNOWN-GAPS.md) lists what is missing and what we know is wrong.

## What it does

- Reads the vote, block, proposer preference, payload-timeliness vote or payload envelope itself, and computes the signing root and, for a block, the state root and the VRF reveal (§7.1, §8).
- Refuses double and surround votes, a second block for a slot, a wrong fee recipient and anything above the key's ceiling.
- Chooses the leaf and writes leaf and message to flash, tied to the chip's rollback counter, before it touches a one-time secret (§6).
- Lets the host search for the randomizer, checks the result, opens the leaf once, and checks the finished signature before it leaves (§7.3).
- Wakes a sleeping copy of a key on a second board, in leaves of its own and above everything the first could have signed (§10.2).
- Signs the registration (the proof of possession) itself, search included (§5.4).

The same crates run in the tests and in the image. Only the flash, the counter, the clock and the random numbers are replaced there.

## What is here

| Directory | What it is |
|---|---|
| `solo/fw` | the image: the parts below behind a USB wire. `solo/fw/src/test_parts.rs` holds the two stand-ins |
| `solo/host` | `solo-host`: makes public test keys or imports trial keys of pqkeygen, does the search, talks to the board, checks every signature, and tries to cheat the board |
| `parts/api` | the types, the traits between the parts, and the wire format |
| `parts/signer` | BEGIN and FINISH, duty rules, rate cap, retries, admin commands |
| `parts/store` | records, log, rollback counter, start, wipe |
| `parts/duty` | from a consensus message to the 40 bytes that get signed; fork schedule; VRF reveal |
| `parts/lean` | the leanXMSS steps of one signature |
| `parts/chip` | the chip's drivers, and `chiptest`, which checks them on a board |
| `bsp-u585` | board support: clocks, USB, watchdog, the way into the chip's own loader |
| `hal`, `hal-mem` | the flash, clock and random-number traits; in-memory versions of them for the tests, with power cuts and damaged words |

## Test without a board

You need `rustup`, which picks the Rust version in `rust-toolchain.toml`.

```sh
./test.sh
```

Don't run it as root: one test checks that an unreadable directory is refused, and root can read every directory. It runs five sets of tests with debug assertions and overflow checks on, and prints a line for each. The first run downloads the dependencies. The expected values in `parts/duty/testdata` come from separate Python programs: `duty.txt` and `block_state.txt` from the official SSZ library and the executable consensus specs, `pop_vectors.txt` from the EIP texts. Those programs aren't published yet.

## Build, flash and try it

[`RUN.md`](RUN.md) goes step by step. We have seen the answers of steps 2 to 14 and of the import from pqkeygen on a board, once; the other ones come from the code.

## Licence

[Apache-2.0](LICENSE). Code of others: [`THIRD-PARTY.md`](THIRD-PARTY.md).
