# eth-hw-signer

[![CI](https://github.com/Vany/eth-hw-signer/actions/workflows/ci.yml/badge.svg)](https://github.com/Vany/eth-hw-signer/actions/workflows/ci.yml)

**Open firmware that will keep leanXMSS validator keys on a small locked STM32U5 board.**

leanXMSS is the hash-based signature scheme planned to replace BLS for Ethereum validators. Each key is a large set of one-time keys, called leaves. Two different messages signed with one leaf make forgeries possible, so the signer must never use a leaf twice, not even after a power cut or a restored backup. That is the board's main job.

> **Status: early.** The board makes real leanXMSS signatures today, with a test key compiled in. It does not yet store keys, parse messages, apply duty rules or prevent leaf reuse. Don't use it with real validator keys.

## What works today

Measured on an STM32U585 at 160 MHz on 29 December 2026, with a test key of 2^23 leaves and the randomizer search on an Apple M5 Pro laptop:

| | |
|---|---|
| One signature, median of 64 in a row | 42 ms, of which the board works 35 ms |
| First signature once the board is up again after a restart, median of 3 | 57 ms; about 1.3 s counted from the reset, 0.6 s of it a fixed wait in the test program |
| Rate on one board, calculated from the mean | about 68 signatures in 3 s; the finished firmware will cap one key at 35 in a burst |

The whole run made 68 signatures: 64 in a row, one before them and three after restarts. A separately written checker accepted all of them. They use 65 leaves, because this firmware signs the same first message on the same first leaf after each restart. The measuring firmware, its host program, the checker and the full list of signatures are in [`leanxmss-bench/`](leanxmss-bench/), together with what these numbers leave out and how to repeat them.

## What we are building

- **The board decides.** It will parse every message, compute the signing root itself, and refuse anything that breaks the duty rules. It will never sign a bare hash from the host.
- **Record first.** Leaf and message will be written to the board's flash, tied to a hardware counter outside the flash, before any one-time secret is touched.
- **The host searches, the board checks.** A leanXMSS signature needs a random value that is retried until the message hash fits. That search takes seconds on the chip, so the host does it. What this costs in security has not been reviewed by an outside cryptographer yet.
- **One board signs for a key.** A second board will hold a sleeping copy that only the operator can wake. There is no automatic failover.

**Before mainnet.** We won't recommend mainnet use until there are three months of continuous duties on a test network, a peer audit of the code that decides what may be signed, and the cryptographer's review.

## Not done yet

- [ ] Message parsing, duty rules, the permanent leaf record and rollback protection
- [ ] Sealed keys, encrypted import, the VRF and the sleeping copy
- [ ] Secure boot, the permanent lock and signed updates
- [ ] A validator client connected to the board
- [ ] The outside cryptographer's review
- [ ] A long run on a public post-quantum network
- [ ] The first signed, reproducible release

## The earlier BLS design

This project began as a BLS signer. We have stopped that work and are not building it further. These parts of the repository come from it, and we expect to reuse some of the code:

- [`docs/`](docs/README.md): the BLS design, with its two modes, SOLO and CLUSTER. **It does not describe the leanXMSS signer.**
- `core`, `device`, `router`: the host service described below. It signs with BLS and does not talk to a board.
- `bench/`, `bsp-u585/`, `fw-measure/`: the BLS benchmark firmware and board support described below.

## The BLS host service

The host side of the BLS design, in Rust. It does not talk to a board: the signing backends are a mock and a software device for testnets.

| Crate | What it is |
|---|---|
| `core` (`signer-core`) | `no_std` signing core written to be shared with firmware: SSZ signing roots, signing domains, EIP-2333/2334 key derivation, EIP-3076 slashing rules, BLS12-381 signing via `blst` |
| `device` (`signer-device`) | Remote-signing API v1.4 request types, fork schedules (mainnet, Sepolia, Hoodi), the `DeviceClient` trait and backends: `mock` (deterministic, not cryptographic), `soft` (real BLS with keys in process memory, a persistent EIP-3076 slashing database, **testnets only**), `emulator` (stub) |
| `router` (`signer-router`) | The HTTP service ([Ethereum Remote Signing API v1.4](https://github.com/ethereum/remote-signing-api), Web3Signer-compatible): `GET /upcheck`, `GET /api/v1/eth2/publicKeys`, `POST /api/v1/eth2/sign/{identifier}`; key sources for `soft`: EIP-2335 keystores or HashiCorp Vault KV v2 with client-certificate auth; the `vault-put` subcommand imports keystores into Vault |

### Build and test

Rust 1.100.0, pinned in `rust-toolchain.toml`; `blst` needs a C compiler.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p signer-router -- --help
```

`cargo test` needs `vault` (on `PATH`, or `VAULT_BIN`) and `openssl` on `PATH`: the real-Vault tests (`router/tests/vault_real.rs`) start throwaway dev Vaults and make throwaway client certificates. Without them those tests fail; they never pass silently. `SIGNER_ALLOW_SKIP=1` is the explicit opt-out: a missing tool then prints `SKIPPED`, and the run is marked partial, so it is never all green. CI does not set it. One test needs root and is `#[ignore]`d (`other_owner_file_is_refused_as_root`); run it with `sudo cargo test -- --ignored other_owner`. Some other tests check that file permissions are enforced and refuse to pass as root; `scripts/test.sh` (what CI runs) runs the suite as an unprivileged user and then the root-only test, in a root container.

The same environment CI uses is a Docker image, built once from `docker/dev.Dockerfile` and rebuilt only when that file or `rust-toolchain.toml` changes. It has the pinned Rust, the Cortex-M33 target (`thumbv8m.main-none-eabihf`), `arm-none-eabi-gcc`, `vault` and `openssl`. To run in it:

```sh
scripts/dev.sh                                    # scripts/test.sh: the test suite as CI runs it
scripts/dev.sh cargo build -p signer-core --target thumbv8m.main-none-eabihf
```

### Running the router

`signer-router --device-backend <mock|soft|emulator> --key-map <file>` maps `0x`-prefixed public keys to device ids (TOML or JSON) and listens on `127.0.0.1:9000` by default. `--device-backend` is required, so nobody runs the mock by accident:

- `mock` returns fake signatures and says so in the log (`WARN backend=mock: signatures are FAKE`). It is for wiring tests against a validator client, not for real duties, and has no slashing protection.
- `soft` signs with real BLS keys decrypted into process memory. It needs `--slashing-db <file>` (EIP-3076 interchange, created once with `--slashing-db-create`) and `--genesis-validators-root 0x…`, and it refuses mainnet. **Insecure by design: testnets only, never real validator keys.**
- `emulator` is a stub.

`--help` lists every flag.

## The BLS benchmark firmware

For the STM32U585CIU6 board: a benchmark of BLS signing with blst — hash-to-G2, scalar multiplication and the full sign — checked against the [Ethereum BLS test vectors](https://github.com/ethereum/bls12-381-tests), with stack and heap measurement.

- `fw-measure/` — the measurement crate (stack paint / high-water, counting allocator), one copy.
- `bench/core` — the benchmark itself: vectors parsed into constants at build time, the three measured operations, the report.
- `bench/an505` — the same benchmark as a QEMU smoke on a Cortex-M33 (proves function and vector match, not timing).
- `bsp-u585/` — board support: clock tree, DWT cycle counter, RTT, USB CDC, chip identity.
- `bench/u585` — the firmware image for the board: it runs the benchmark, prints the report over RTT and serves it over USB CDC on request.
- `bench/day/RUNBOOK-M0.md` — how to run it on a board (flashing over DFU or SWD, reading the report).

Building for the board needs the Cortex-M33 target and the board's crystal frequency (25 MHz):

```
rustup target add thumbv8m.main-none-eabihf
cd bench/u585 && U585_HSE_HZ=25000000 cargo build --release
```

The QEMU smoke runs anywhere the cross toolchain is (it skips loudly when it is not):

```
cd bench/an505 && ./ci.sh
```

## Review policy

The maintainer approves every change to the firmware and the signing path before it lands on `main`, and `main` must pass CI. Every release will get a named human review before it is tagged.

## License

[Apache-2.0](LICENSE)
