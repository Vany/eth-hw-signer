[eth-hw-signer](../README.md) › [Docs](README.md) › Threat model

# Threat model: what we promise and what we don't

> **Status: preliminary.** Everything about chip protection is a trust boundary not yet confirmed by code or by measurement on hardware.

The attacker we design against holds root on the signing host. This page states what such an attacker can and cannot get, then goes attacker by attacker, and ends with what we explicitly do not promise.

## What we promise

**Someone who fully controls the signing host gets neither a key nor a slashable signature.**

They can:
- stop signing;
- get valid attestations for a head of their choosing;
- redirect block rewards where the fee recipient cannot be checked (a block signed by its header, without proof of the body);
- in SOLO, get future duties signed within the jump limit, and step further by repeating requests (missed and pre-signed duties, no slashing);
- push the floors of every key on a board ahead (in SOLO without bound; in CLUSTER up to the trusted-time horizon): one key stepped far ahead, then one unclean power loss makes the board's single flash bound every key's floor (missed duties, no slashing; the response is below).

In CLUSTER the promise holds as long as the arbiter dongle is not physically attacked while that host is also compromised, and fewer than q time sources lie.

## Attackers and what stops them

| Attacker | What stops them | What remains |
|---|---|---|
| Root on the host | the board parses, computes roots and keeps floors itself; the key never leaves the board in the clear | see above |
| Root on the host, stepping floors ahead | the jump limit per request; the watcher's "signed ahead" alarm on the first step, and the alarm on an unexpected restart; exits never go through the board's floors (EIP-7002, or a VOLUNTARY_EXIT signed in advance) | the floors of every key on the board pushed ahead until the incident response: one compromised session steps a key ahead in seconds, and one unclean power loss spreads that to every key; without bound in SOLO, and in CLUSTER only up to the trusted-time horizon unless q time sources lie. The cost is replacing the keys (exit queue plus activation of the new deposits), never a slashing unless the board's flash is rolled back |
| The key server compromised | it holds only ciphertext sealed by the board; reassignment needs M-of-N admin signatures; the board checks the retirement record itself | it can refuse service |
| The network, USB | an encrypted, authenticated channel between pinned keys; every load proves identity | denial of service only |
| A thief with a board taken out of the rack | the board is empty; a reload needs its identity, its rack host, the rack's address, and no revocation | a thief with the board **and** control of the rack host, until revocation |
| A thief who opens the case | the tamper sensor; the board zeroes its identity key and the chip erases key RAM | defeating the sensor while the board is off; a power cut during the zeroing; fast glitches |
| A lab with a board carried off powered down | the board holds no validator key; revocation, targeted within 12 h of the alert, closes the key server to it; a persistently lowered chip lock burns the identity key at the next power-on (preliminary) | a lab that extracts a key (two faults or a laser; about a week by analogy with PSA evaluation classes, not evaluated) before detection plus revocation. The condition is plausible, not proven, and holds only while the ciphertexts exist only in the key server and its snapshots; see [theft-and-exit.md](theft-and-exit.md#a-board-carried-off-powered-down) |
| An attack in place (working on, or relaying, a board still in its rack) | the locked, alarmed rack and the tamper sensor; exit on doubt | time to extract the key versus the exit window; see [theft-and-exit.md](theft-and-exit.md#the-site-condition) |
| CLUSTER: the arbiter compromised (a physical attack on the dongle: chip opened, or power, clock or flash tampered with at the service machine; the machine compromised only remotely delays votes, preliminary) | one vote per term, written before answering; a board needs two of three | a pair if the arbiter is compromised **with** a host, or with the link between sites cut |
| CLUSTER: lying time sources | a quorum of q pinned sources, on the board's own nonce; a liar can only widen the interval | a pair if q or more lie **and** a host is compromised |

**A compromised host is an incident.** It is declared by the watcher's "signed ahead" alarm or by any other evidence that the host is compromised. A compromised host does not mean the keys leaked. Still, every key on that board is exited and replaced by a new key: the old keys are not resumed, and no floor is ever lowered. The reason: the board may have released far-ahead signatures to the host, and a slashing needs no inclusion and has no age limit before the validator's withdrawable epoch. So any lower floor could produce a double vote or a surround. Exits don't use the board: an EIP-7002 request from the withdrawal address, or a VOLUNTARY_EXIT signed in advance and kept offline (for CSM, Ejector). An operator who resumes the old keys anyway does so at their own risk; the board still never lowers a floor. There is no rate limit on floor advance; this response replaces one.

## What we don't promise

- **The operator's stored key is the whole key, forever.** This system does not protect a mnemonic or keystore the operator keeps; that is the operator's job.
- **Import is trusted.** Nobody vouches for a board's public key at import; setup must happen offline on a clean machine.
- **A board's device key plus any of its ciphertexts is the validator key.** Protection rests on keeping it in the chip.
- **An old board with an old ciphertext** is a working copy of the key until its identity key is destroyed or it is revoked.
- **The scalar is open in RAM** for the duration of one multiplication. RAM encryption does not protect against code in the secure half or side channels; we keep constant time and rate limits, and accept this risk.
- **Cold-boot memory attacks:** accepted; key RAM is erased on tamper.
- **Flash rollback or cloning** by physical attack: only a hardware monotonic counter would close it, still to be tested. A thief who does this can only slash the validator, not gain from it.
- **A stolen running board** signs until discovered. In SOLO it cannot slash on its own; a revocation does not stop a running board, only its next load does, which is why doubt leads to exit.
- **An operator cut off from the network while the thief is not:** the window is not bounded, but there is no slashing.
- **Imported keys and DVT shares existed outside the system before import;** protection starts at import.
- **A sudden power loss** costs up to 10 epochs of missed duties.
- **The rack host is a single point of failure** for the availability of its boards.
- **No independent audit** is part of the grant; a peer audit comes before any mainnet recommendation.
- **Whoever holds the admin-key threshold** and the host can, after the delay, do dangerous operations; the delay helps only if the alert reaches someone.
- **The fee recipient inside an MEV block** (the builder's payment) is not checked.

## See also

- [Theft and exit](theft-and-exit.md): the stolen-board cases and the site condition.
- [Modes](modes.md#where-cluster-can-fail): where CLUSTER can fail.
- [Slashing protection](slashing-protection.md): the far future and the jump limit.
- [Specification](specification.md), §11 and the L-table of accepted limits.
