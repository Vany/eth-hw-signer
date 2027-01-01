# Third-party code

Cargo fetches the dependencies at the exact versions and commits in the `Cargo.lock` files.

| Dependency | Used for | Licence |
|---|---|---|
| `lean_xmss`, `lean_vrf`, `keccak256` from [leanVM](https://github.com/leanEthereum/leanVM), commit `10faa2fc` | the leanXMSS scheme: addresses, digits, chains and parameters in the firmware; signing and verification in the host program; the VRF tree in the host program; the hashing everywhere | MIT or Apache-2.0 (© 2026 leanEthereum) |
| [Embassy](https://github.com/embassy-rs/embassy) crates, and `stm32-metapac` | clocks, USB, timers, flash, random numbers, async executor on the STM32 | MIT or Apache-2.0 |
| `cortex-m`, `cortex-m-rt` | start-up and core registers | MIT or Apache-2.0 |
| `sha2` from [RustCrypto](https://github.com/RustCrypto/hashes) | SHA-256 for signing roots and state roots | MIT or Apache-2.0 |
| `aes`, `ctr`, `scrypt`, `pbkdf2`, `hmac`, `hkdf`, `zeroize` from [RustCrypto](https://github.com/RustCrypto) | opening a keystore of pqkeygen (ERC-8519) in the host program | MIT or Apache-2.0 |
| `serde`, `serde_json`, `unicode-normalization` | reading keystores and their record of used leaves (EIP-8559) in the host program | MIT or Apache-2.0 |
| `rtt-target` | debug print channel | MIT |

`randomizer_plus` is private in leanVM, so its arithmetic is written out again in `parts/lean/src/lib.rs`, `solo/host/src/search.rs` and two test files, in the same way as there (MIT or Apache-2.0, © 2026 leanEthereum; used here under Apache-2.0). `parts/lean` also follows leanVM's scheme step by step, so that both give the same bytes. No other third-party source is copied.

Everything these pull in is under MIT, Apache-2.0, BSD-3-Clause, Zlib, the Unlicense or Unicode-3.0. An image you build contains that code: keep its notices if you hand the image on.

Test data: `parts/duty/testdata` was made with the official [consensus-specs](https://github.com/ethereum/consensus-specs) (CC0) and its SSZ library. `solo/host/tests/pqkeygen` holds the example keystores of [ERC-8519](https://github.com/ethereum/ERCs) (CC0) and four files that [pqkeygen](https://github.com/lidofinance/pqkeygen) wrote for us, with public test words and a public password.
