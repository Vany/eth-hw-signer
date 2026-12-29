# Third-party code

Cargo fetches the dependencies at the exact versions and commits in the `Cargo.toml` and `Cargo.lock` files.

| Dependency | Used for | Licence |
|---|---|---|
| `lean_xmss`, `keccak256` from [leanVM](https://github.com/leanEthereum/leanVM), commit `10faa2fc` | the leanXMSS scheme: addresses, digits and parameters in the firmware; signing and verification in the host program and the checker; the hashing in the host's search | MIT or Apache-2.0 (© 2026 leanEthereum) |
| [Embassy](https://github.com/embassy-rs/embassy) crates | clocks, USB, timers, async executor on the STM32 | MIT or Apache-2.0 |
| `cortex-m`, `cortex-m-rt`, `cortex-m-semihosting` | start-up and core registers | MIT or Apache-2.0 |
| `rtt-target` | debug print channel | MIT |

Copied from leanVM (MIT or Apache-2.0, © 2026 leanEthereum; used here under Apache-2.0), because it is private there:
- `randomizer_plus` in `code/lean-core/src/signer.rs`, nearly line for line;
- two one-line expressions in `code/lean-core/tests/xmss.rs`, marked there; the second is also in the tests of `code/lean-host/src/search.rs`.

`lean-core` also follows leanVM's scheme step by step, so that both give the same bytes. No other third-party source is copied.

Everything these pull in is under MIT, Apache-2.0, the Unlicense or Unicode-3.0. An image you build contains that code: keep its notices if you hand the image on.

Known answers for Keccak: the Keccak team's and NIST's published examples and Ethereum's `keccak256`; one was computed for these tests and is checked against leanVM.
