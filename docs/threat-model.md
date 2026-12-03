# Threat model: what we promise and what we don't

Status: preliminary. Everything about chip protection is a trust boundary not yet confirmed by code or by measurement on hardware.

## What we promise

**Someone who fully controls the signing host gets neither a key nor a slashable signature.**

They can:
- stop signing;
- get valid attestations for a head of their choosing;
- redirect block rewards where the fee recipient cannot be checked (a block signed by its header, without proof of the body);
- in SOLO, get future duties signed within the jump limit, and step further by repeating requests (missed and pre-signed duties, no slashing).

In CLUSTER the promise holds as long as the arbiter dongle is not physically attacked while that host is also compromised, and fewer than q time sources lie.

## Attackers and what stops them

| Attacker | What stops them | What remains |
|---|---|---|
| Root on the host | the board parses, computes roots and keeps floors itself; the key never leaves the board in the clear | see above |
| The key server compromised | it holds only ciphertext sealed by the board; reassignment needs M-of-N admin signatures; the board checks the retirement record itself | it can refuse service |
| The network, USB | an encrypted, authenticated channel between pinned keys; every load proves identity | denial of service only |
| A thief with a board taken out of the rack | the board is empty; a reload needs its identity, its rack host, the rack's address, and no revocation | a thief with the board **and** control of the rack host, until revocation |
| A thief who opens the case | the tamper sensor; the board zeroes its identity key and the chip erases key RAM | defeating the sensor while the board is off; a power cut during the zeroing; fast glitches |
| An attack in place (working on, or relaying, a board still in its rack) | the locked, alarmed rack and the tamper sensor; exit on doubt | time to extract the key versus the exit window; see [theft-and-exit.md](theft-and-exit.md#the-site-condition) |
| CLUSTER: the arbiter compromised (a physical attack on the dongle: chip opened, or power, clock or flash tampered with at the service machine; the machine compromised only remotely delays votes, preliminary) | one vote per term, written before answering; a board needs two of three | a pair if the arbiter is compromised **with** a host, or with the link between sites cut |
| CLUSTER: lying time sources | a quorum of q pinned sources, on the board's own nonce; a liar can only widen the interval | a pair if q or more lie **and** a host is compromised |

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
