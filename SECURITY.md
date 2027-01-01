# Security

**There is no release yet, and nothing here is fit for real validator keys.** Reports are still welcome, about the code and about the [specification](docs/specification.md).

**Please report privately,** through GitHub: [report a vulnerability](https://github.com/Vany/eth-hw-signer/security/advisories/new). Don't open a public issue for it.

Most useful are:
- a way to get two different messages signed with one leaf;
- a way to get a slashable signature, or one for another network;
- a way for the host to read a secret or lower the board's record;
- a mistake in the argument that the host may do the search (specification, section 7.3).

Known gaps are in the test firmware's [KNOWN-GAPS.md](solo-fw/KNOWN-GAPS.md) and in the specification: section 2 (what we don't cover), section 7.4 (faults) and section 13 (open points). The test firmware follows an older design than the specification, so please say which of the two you mean. `solo-fw` checks no admin signature and doesn't protect the key, as its README says. `leanxmss-bench` has a public test key and no protection against reusing a leaf, by design.
