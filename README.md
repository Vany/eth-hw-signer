# eth-hw-signer

[![CI](https://github.com/Vany/eth-hw-signer/actions/workflows/ci.yml/badge.svg)](https://github.com/Vany/eth-hw-signer/actions/workflows/ci.yml)

**Open firmware that keeps Ethereum validator keys on a locked STM32U5 board, behind the standard remote-signing API.**

The host can be fully compromised and still not get a validator key or a slashable signature.

- **Drop-in.** Lighthouse, Teku, Nimbus, Prysm and Lodestar work with it as a Web3Signer-compatible remote signer, no patches (the five-client demo is still to do).
- **The board decides.** It parses every duty, computes the signing root itself and keeps its own slashing protection in flash. It never signs a bare hash from the host.
- **Keys leave the chip only sealed.** Once imported, a validator key leaves the board only as ciphertext, sealed under a key bound to the chip. There is no export command, and a board without power holds no validator key. Physical attacks on the chip are covered in the threat model.
- **Two modes, open and cheap.** **SOLO** (each key on exactly one board) and **CLUSTER** (two boards at two sites plus an arbiter at a third, takeover with no human in the loop). Apache-2.0; the board costs about $11.

```mermaid
flowchart LR
    VC["Stock validator client<br/>Lighthouse · Teku · Nimbus · Prysm · Lodestar"]
    HS["eth-hw-signer host service<br/>(Rust, untrusted for safety)"]
    B1["Board 1<br/>STM32U585"]
    B2["Board 2<br/>STM32U585"]
    BN["…"]
    KS(["key server<br/>(ciphertexts only, used at boot<br/>or after a lost session)"])
    VC -- "remote-signing API v1.4+<br/>(Web3Signer-compatible)" --> HS
    HS -- "USB, encrypted<br/>and authenticated" --> B1
    HS --> B2
    HS --> BN
    KS -. "sealed key, at boot or after<br/>a lost session, to its holder" .-> B1
```

> **Status: early.** The specification is written and public, and the host service has run on a Hoodi test stand with a software backend. Nothing runs on a physical board yet: the first step is the signing benchmark on the real chip. See [Status](#status).

**[Documentation](docs/README.md)** · [Specification](docs/specification.md) · [Architecture](docs/architecture.md) · [Modes](docs/modes.md) · [Key lifecycle](docs/key-lifecycle.md) · [Slashing protection](docs/slashing-protection.md) · [Theft and exit](docs/theft-and-exit.md) · [Threat model](docs/threat-model.md)

---

## How it fits

Validator clients need no changes: to them this is just a remote signer. The host service queues duties and passes each one to the board that holds the key. **The board makes every decision that matters.** Details: [docs/architecture.md](docs/architecture.md).

## What the board guarantees

| | |
|---|---|
| 🔒 **The key stays in the board** | A key is imported by a command signed with admin keys kept in hardware tokens, off the server. The board seals it under a key derived inside the chip (the STM32U5 hardware-unique key, which software cannot read) and returns only ciphertext. There is no export command. The key server stores only that ciphertext and hands it out at boot or after a lost session. In the board's RAM the key stays encrypted; it is decrypted for one signature and wiped. Cut the power or break the session with its host, and the key is gone from the board. |
| 🧮 **The board computes what it signs** | It parses the request and derives the signing root itself, from the fork schedule it stores. It never signs a bare hash from the host. |
| 🛡️ **Slashing protection lives in the board** | The board keeps its floors in flash. They only move forward and are written before a signature is released; a crash in the middle of the write counts as signed. The host's usual EIP-3076 database stays as a second, independent check. |
| ⛔ **Dangerous messages are refused** | Only validator duties are signed. Exits, deposits and withdrawal-credential changes are always refused. Loading a key onto a board, moving it, or changing the policy (fee recipient, gas-limit range) needs M-of-N admin signatures and a delay the board enforces, which survives a reboot. |

**Threat model: the host is compromised.** An attacker with root on the host can stop signing and can get valid attestations for a head of their choosing. They cannot get a key or a slashable signature, and cannot re-register the validator with relays under another fee recipient. The full list of what we promise and what we don't is in [docs/threat-model.md](docs/threat-model.md).

## Two modes

Both ship together.

- **SOLO: each key on exactly one board.** No standby, no failover and no clock. A board with its own floors in flash cannot produce a slashable pair by itself, so SOLO never allows a second signer. A failed board means missed duties until the key is moved to a replacement board (see [docs/key-lifecycle.md](docs/key-lifecycle.md)).
- **CLUSTER: two boards, two sites.** Each key is loaded on two boards at two sites, and a board signs only while it holds a lease: two of three votes for the current term, from the two boards and an arbiter dongle, in a service machine at a third site, that holds no validator keys. Each board checks the votes itself and gets signed time from several independent sources. If a site fails, the other board takes over within a few epochs, with no human in the loop.

How each mode works, what it costs and where it can fail: [docs/modes.md](docs/modes.md).

## Power loss, theft and tampering

In short (details in [docs/key-lifecycle.md](docs/key-lifecycle.md) and [docs/theft-and-exit.md](docs/theft-and-exit.md)):

- **The board has no battery.** A power-off keeps only flash: firmware, configuration, the device identity key and the slashing-protection floors. No validator key material survives.
- **After any power loss the board is empty and asks the key server again.** The key server hands the key to a board that proves its identity, has a session with its pinned rack host, and calls from the rack's allowed address, unless the key or the board has been revoked or put on hold. A board that is refused logs the answer and keeps asking.
- **Against theft** the layers are the board's identity key, the rack host that holds the board's unlock key, the key server's address allowlist, and revocation. In practice a thief needs the board plus control of the rack host, and only until the operator revokes.
- **The case holds a tamper sensor potted into the enclosure that is destroyed when the case is opened.** A tamper the chip detects makes the board overwrite its own identity key with zeros. From then on it can never authenticate, and the key server simply never answers it: no tamper message travels over the network, so there is nothing to forge.
- **When in doubt, exit.** Every key has a pre-signed voluntary exit. A stolen or doubtful board means the exit is broadcast and the key is never loaded anywhere again.

## Hardware

**STM32U585**: Cortex-M33 with TrustZone and the SAES block.

- The key, the parser and the floors live in the secure half of the firmware.
- A hardware-unique key seals the validator keys.
- Debug is locked permanently (RDP2, with no regression key provisioned).
- The STM32U585 holds PSA Certified Level 3 with ST's reference firmware (TF-M; certificate 0632793519478-10101, 2023), and ST states it is SESIP3 certified; the same family runs in Trezor's Safe 7. These certificates cover ST's firmware, not ours.

The board is an STM32U585 core board at about $11. At ~100 validators per board that is about 11 cents of hardware per validator. The real number of validators per board comes from the benchmark.

## Status

**Done**
- Specification: both modes, device protocol, slashing protection, threat model. It is public: [docs/specification.md](docs/specification.md) (normative).
- Host service: remote-signing API endpoints, signing core with EIP-2333/2334 derivation, EIP-3076 rules, Electra types; a software backend with a persistent EIP-3076 slashing database and a Vault key source, used on a Hoodi test stand; 284 tests passing.
- Firmware proof of concept: BLS signing in an emulator, matching our signing core and an independent reference (signing path only).

**Not done yet**
- [ ] Signing benchmark on the STM32U585, with a sizing table
- [ ] Board firmware with secure boot, lock-down and the tamper sensor
- [ ] Devnet demo with all five clients
- [ ] 30 days of live duties on Hoodi
- [ ] First signed reproducible release

## Limits

- The boundary is a general-purpose security microcontroller, not a certified secure element running our code. It stops a remote attacker on the host. Against a lab working on a board in place it buys time, not certainty: see [docs/theft-and-exit.md](docs/theft-and-exit.md). Racks must be locked and alarmed. There is no remote attestation.
- Locking a board cannot be undone.
- If the same key also runs in some other signer, this system cannot know.
- SOLO: a failed board means missed duties until the key is moved to a replacement board (see [docs/key-lifecycle.md](docs/key-lifecycle.md)). CLUSTER: a site failure costs a few epochs of missed duties, and the remaining boards carry twice the keys, which may not fit in the attestation window until the site is back (the benchmark decides).
- CLUSTER relies on the arbiter and the time sources: a compromised arbiter (a physical attack on its dongle; a service machine compromised only remotely delays votes, preliminary) together with a compromised host, or a quorum of lying time sources together with a compromised host, can produce a slashable pair. See [docs/modes.md](docs/modes.md).
- The fee recipient is checked in builder registrations always, and in a proposed block only when the client sends proof of the body (today, Nimbus). The builder's payment inside an MEV block is not checked. From the Gloas fork (ePBS; not yet scheduled on mainnet) the board also checks the fee recipient in its own payload envelope, and the builder's fee recipient becomes checkable through the proposer preferences and the bid.
- After a sudden power loss a board may skip up to about an hour of duties. That is a missed duty, not a slashing.

## DVT

The signer is DVT-compatible by design: to the board, a DVT key share is just another BLS key. An Obol cluster member runs a stock validator client behind Charon, so it can keep its share on a board. We will test this on Hoodi, and check SSV the same way. DVT is not a second copy of a key and does not replace CLUSTER.

## Documentation

| Document | What it covers |
|---|---|
| [docs/README.md](docs/README.md) | The documentation index and a suggested reading order |
| [docs/architecture.md](docs/architecture.md) | Components, the signing path, admin commands, the device protocol, self-attestation |
| [docs/modes.md](docs/modes.md) | SOLO and CLUSTER: leases, the arbiter, time, the service, where CLUSTER can fail |
| [docs/key-lifecycle.md](docs/key-lifecycle.md) | Where each secret lives, loading a key, power loss, tampering, revocation |
| [docs/slashing-protection.md](docs/slashing-protection.md) | Floors in the board, the bound written ahead, the far future, the start-of-run floor, the host's second line |
| [docs/theft-and-exit.md](docs/theft-and-exit.md) | Layers against a stolen board, exit on doubt, a young validator, the site condition |
| [docs/threat-model.md](docs/threat-model.md) | What we promise, what we don't, attacker by attacker |
| [docs/specification.md](docs/specification.md) | The full specification (normative), with a map of where each part is explained |

## Host service: what is in this repository

The host side, in Rust. It does not talk to a board yet: today the signing backends are a mock and a software device for testnets.

| Crate | What it is |
|---|---|
| `core` (`signer-core`) | `no_std` signing core shared with the future firmware: SSZ signing roots, signing domains, EIP-2333/2334 key derivation, EIP-3076 slashing rules, BLS12-381 signing via `blst` |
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
- `soft` signs with real BLS keys decrypted into process memory. It needs `--slashing-db <file>` (EIP-3076 interchange, created once with `--slashing-db-create`) and `--genesis-validators-root 0x…`, and it refuses mainnet. **Insecure by design: testnets only, never real validator keys.** It is the backend the Hoodi test stand has run on.
- `emulator` is a stub.

`--help` lists every flag.

### Review policy

The maintainer approves every change to the firmware and the signing path before it lands on `main`, and `main` must pass the checks above. Every release gets a named human review before it is tagged.

## Firmware for STM32U585

The signer firmware target is the STM32U585CIU6 board. What is in this repository today is its first slice: an M0 benchmark of BLS signing with blst — hash-to-G2, scalar multiplication and the full sign — checked against the [Ethereum BLS test vectors](https://github.com/ethereum/bls12-381-tests), with stack and heap measurement, so the number of validators per board comes from the chip and not from a guess.

- `fw-measure/` — the measurement crate (stack paint / high-water, counting allocator), one copy.
- `bench/core` — the benchmark itself: vectors parsed into constants at build time, the three measured operations, the report.
- `bench/an505` — the same benchmark as a QEMU smoke on a Cortex-M33 (proves function and vector match, not timing).
- `bsp-u585/` — board support: clock tree, DWT cycle counter, RTT, USB CDC, chip identity.
- `bench/u585` — the firmware image for the board: it runs the benchmark, prints the report over RTT and serves it over USB CDC on request.
- `bench/day/RUNBOOK-M0.md` — the bench-day procedure (flashing over DFU or SWD, reading the report).

Building for the board needs the Cortex-M33 target and the board's crystal frequency (25 MHz):

```
rustup target add thumbv8m.main-none-eabihf
cd bench/u585 && U585_HSE_HZ=25000000 cargo build --release
```

The QEMU smoke runs anywhere the cross toolchain is (it skips loudly when it is not):

```
cd bench/an505 && ./ci.sh
```

## License

[Apache-2.0](LICENSE)
