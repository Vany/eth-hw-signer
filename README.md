# eth-hw-signer

[![CI](https://github.com/Vany/eth-hw-signer/actions/workflows/ci.yml/badge.svg)](https://github.com/Vany/eth-hw-signer/actions/workflows/ci.yml)

**Open firmware for a leanXMSS Ethereum validator signer, on a small board you buy and flash yourself.**

In the finished product the board will read every message itself and decide what may be signed. It will get its validator keys encrypted at each start and lose them when the power goes. Someone with root on the computer it is plugged into should get no key and no slashable signature. It is for operators with tens or a few hundred validators on their own machines: a board works with 10 keys, so 100 validators need 10 boards and a spare.

leanXMSS is the hash-based signature scheme planned to replace BLS for Ethereum validators. Each key is a large set of one-time keys, called leaves. Two different messages signed with one leaf make forgeries possible, so the signer must never use a leaf twice, not even after a power cut or with an old copy of its memory put back. That is the board's main job.

> **Not ready. Don't use it with real validator keys.** The board makes real leanXMSS signatures, with a test key. The [test firmware](solo-fw/) that reads messages and keeps the record is written, for test keys only. Most of its tests so far ran on a software model of the board; it has also [run on a real one](solo-fw/FIRST-RUN.md). There is no release yet.
>
> **The design changed on 1 January 2027.** The [specification](docs/specification.md) describes the new one. No firmware follows it yet: what has run is the older design.

## Buy and flash

The prototype is a stock WeAct STM32U585CIU6 core board, about $14 with a coin cell and its holder. The design isn't tied to this chip: if a more suitable one turns up, we change it. It will stay a ready-made board that anyone can buy. We don't sell or ship hardware. We will publish signed releases and a guide: buy the board, flash it, lock it for good. None of that exists yet.

Two kinds of signing firmware have run on a board, both with public test keys: the [measuring firmware](leanxmss-bench/), whose signatures you can also check without a board, and the [test firmware](solo-fw/), first on [1 January 2027](solo-fw/FIRST-RUN.md).

## Where it stands

| | Real board | Software model | On paper |
|---|:---:|:---:|:---:|
| leanXMSS signature, with the search on the host | ✓ | ✓ | |
| Message parsing and duty rules | one board: votes, blocks, envelopes | ✓ | |
| Permanent leaf record, rollback counter (older record) | one board, no cut during a write | ✓ | |
| Rate cap | | ✓ | |
| VRF reveal, block's state root | one board | ✓ | |
| Leaves by epoch, as the ERC-8570 draft asks | | | ✓ |
| Oracle and vault, and dropping the keys without them | | | ✓ |
| Setting up a board at the offline machine; sealed secrets | | | ✓ |
| Changing a board at an agreed epoch | | the host's part only, older firmware | ✓ |
| The same signer as a program, where there is no board | | | ✓ |
| Permanent lock, secure boot | | | ✓ |
| Import of keys made by pqkeygen: trial keys, opened on the host | one board | ✓ | |
| Import of full keys through the offline machine and the safe | | | ✓ |

"One board" means runs on 1 and 2 January 2027, with test keys: the [first run](solo-fw/FIRST-RUN.md), after it a local network, the second time with keys made by pqkeygen, and then a full-size key without a network. The second column is the test firmware in [`solo-fw/`](solo-fw/); what it lacks and what we know is wrong with it is in its [known gaps](solo-fw/KNOWN-GAPS.md). On that network a patched Teku signed through the model and then through the real board, and an unpatched Teku accepted its blocks and votes. That network used consensus-specs from before v1.7.5.

On 1 January 2027 this firmware ran on a real board for the first time, with a test key. It signed an attestation, a block and its envelope, refused all 13 of our attempts to cheat it, and kept its records through a software reset: [the first run](solo-fw/FIRST-RUN.md).

The rules for leaves, for the time limit and for changing a board were also searched for mistakes in small models on a computer. That tests the rules, not a program.

**Next:** power cuts in the middle of a write on the real board, a coin cell, the time a signature takes with the record and the rules, and firmware for the new design.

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
- **Permission runs out.** An oracle, a small server of the operator's in another infrastructure, tells the board the epoch. Without its word the board stops after a limit the operator chose, for example one hour.
- **The board stores no validator key.** At each start it gets them from the operator's vault server, encrypted for that board alone. The keys themselves lie in the operator's offline safe.
- **One board signs for a key.** If it is lost, the operator sets up another one. With a limit of one hour the keys are then silent for a little over an hour after the old board is closed. A planned change has no gap. There is no automatic failover.
- **Without a spare board** the same signer can run as a program: best on a neighbour computer on a serial cable, as a last resort on the host itself, where root can then take the key. Neither has the protection of a locked chip.

**What we don't cover:** an attacker who holds both the oracle and the host or its wire, even one long after the other, and an operator who sets up one key on two running boards.

**[The specification](docs/specification.md)** has the whole design, the threat model, the limits and the open points, with a status beside each part.

## In this repository

| | |
|---|---|
| [`docs/specification.md`](docs/specification.md) | how the signer will be built |
| [`solo-fw/`](solo-fw/) | the test firmware, its host program and tests. It follows the older design. Test keys only; it has run on one real board |
| [`leanxmss-bench/`](leanxmss-bench/) | the measuring firmware, its host program, a separate checker and all 68 signatures |

The project began as a BLS signer. We stopped that work; its design, host service and benchmark are kept under the tag [`bls-design`](https://github.com/Vany/eth-hw-signer/tree/bls-design).

## Security problems and questions

Report a security problem privately: see [SECURITY.md](SECURITY.md). For anything else, open an [issue](https://github.com/Vany/eth-hw-signer/issues) or write in our [thread on the Lido forum](https://research.lido.fi/t/12354).

The maintainer approves every change to the firmware and the signing path, and `main` must pass CI.

## License

[Apache-2.0](LICENSE)
