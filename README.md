# eth-hw-signer

[![CI](https://github.com/Vany/eth-hw-signer/actions/workflows/ci.yml/badge.svg)](https://github.com/Vany/eth-hw-signer/actions/workflows/ci.yml)

**Open firmware for a leanXMSS Ethereum validator signer, on a small board you buy and flash yourself.**

In the finished product the board will hold the validator keys, read every message itself and decide what may be signed. Someone with root on the computer it is plugged into should get no key and no slashable signature. It is for operators with tens or a few hundred validators on their own machines: a board works with 10 keys, and boards come in pairs, so 100 validators need about 10 boards.

leanXMSS is the hash-based signature scheme planned to replace BLS for Ethereum validators. Each key is a large set of one-time keys, called leaves. Two different messages signed with one leaf make forgeries possible, so the signer must never use a leaf twice, not even after a power cut or with an old copy of its memory put back. That is the board's main job.

> **Not ready. Don't use it with real validator keys.** The board makes real leanXMSS signatures, with a test key. The [test firmware](solo-fw/) that reads messages and keeps the record is written, for test keys only. Most of its tests so far ran on a software model of the board; it has [run on a real one once](solo-fw/FIRST-RUN.md). There is no release yet.

## Buy and flash

The prototype is a stock WeAct STM32U585CIU6 core board, about $14 with a coin cell and its holder. The design isn't tied to this chip: if a more suitable one turns up, we change it. It will stay a ready-made board that anyone can buy. We don't sell or ship hardware. We will publish signed releases and a guide: buy the board, flash it, lock it for good. None of that exists yet.

Two kinds of signing firmware have run on a board, both with public test keys: the [measuring firmware](leanxmss-bench/), whose signatures you can also check without a board, and the [test firmware](solo-fw/), [once so far](solo-fw/FIRST-RUN.md).

## Where it stands

| | Real board | Software model | On paper |
|---|:---:|:---:|:---:|
| leanXMSS signature, with the search on the host | ✓ | ✓ | |
| Message parsing and duty rules | once | ✓ | |
| Permanent leaf record, rollback counter | once, no power loss | ✓ | |
| Rate cap | | ✓ | |
| VRF reveal, block's state root | once; the root not checked separately | ✓ | |
| Sleeping copy on a second board, and waking it | | ✓ | |
| Checking the admin's signature on commands | | | ✓ |
| Sealed keys, encrypted import, moving a key | | | ✓ |
| Permanent lock, secure boot, signed updates | | | ✓ |
| Offline tool for making keys | | | ✓ |
| Import of keys made by pqkeygen | | | ✓ |

"Once" is the [first run](solo-fw/FIRST-RUN.md). The second column is the test firmware in [`solo-fw/`](solo-fw/); what it lacks and what we know is wrong with it is in its [known gaps](solo-fw/KNOWN-GAPS.md). On a local network, a patched Teku signed through that model, and an unpatched Teku accepted its blocks and votes. That network used consensus-specs from before v1.7.5.

On 1 January 2027 this firmware ran on a real board for the first time, with a test key. It signed an attestation, a block and its envelope, refused all 13 of our attempts to cheat it, and kept its records through a software reset: [the first run](solo-fw/FIRST-RUN.md).

**Next:** losing power on the real board, the second board, a coin cell, and the time a signature takes with the record and the rules.

**Before mainnet** we want three months of continuous duties on a test network, a peer audit of the code that decides what may be signed, and an outside cryptographer's review of the host search.

## Measured on the board

STM32U585 at 160 MHz, 29 December 2026, a test key of 2^23 leaves, the search on an Apple M5 Pro laptop:

| | |
|---|---|
| One signature, median of 64 in a row | 42 ms, of which the board works 35 ms |
| First signature after a restart, median of 3 | 57 ms once the board is up; about 1.3 s from the reset, 0.6 s of it a fixed wait in the test program |
| Rate on one board, calculated from the mean | about 68 signatures in 3 s; the finished firmware will cap one key at 35 in a burst |

The run made 68 signatures, and a separately written checker accepted all of them. They use 65 leaves, because this firmware signs the same first message on the same first leaf after each restart. [What these numbers leave out, and how to repeat them](leanxmss-bench/).

## How it will work

This is the design. The table above says which parts have run, and where.

- **The board decides.** It parses every message, computes the signing root itself and refuses anything that breaks the duty rules. It never signs a bare hash from the host.
- **Record first.** Leaf and message are in the board's flash, tied to a hardware counter outside the flash, before any one-time secret is touched.
- **The host searches, the board checks.** A signature needs a random value that fits the scheme's rule. Finding it takes seconds on the chip, so the host does it, without any secret. What this costs in security has not been reviewed by an outside cryptographer yet.
- **One board signs for a key.** A second board holds a sleeping copy that only the operator can wake. There is no automatic failover.

**[The specification](docs/specification.md)** has the whole design, the threat model, the limits and the open points, with a status beside each part.

## In this repository

| | |
|---|---|
| [`docs/specification.md`](docs/specification.md) | how the signer is built |
| [`solo-fw/`](solo-fw/) | the test firmware of the signer, its host program and tests. Test keys only; run once on a real board |
| [`leanxmss-bench/`](leanxmss-bench/) | the measuring firmware, its host program, a separate checker and all 68 signatures |

The project began as a BLS signer. We stopped that work; its design, host service and benchmark are kept under the tag [`bls-design`](https://github.com/Vany/eth-hw-signer/tree/bls-design).

## Security problems and questions

Report a security problem privately: see [SECURITY.md](SECURITY.md). For anything else, open an [issue](https://github.com/Vany/eth-hw-signer/issues) or write in our [thread on the Lido forum](https://research.lido.fi/t/12354).

The maintainer approves every change to the firmware and the signing path, and `main` must pass CI.

## License

[Apache-2.0](LICENSE)
