# The first run on a real board

*1 January 2027, 19:50 to 19:52 UTC. One WeAct STM32U585 board, unlocked, without a coin cell, with a public test key. Steps 2 to 11 of [RUN.md](RUN.md), once. The board had run another image before, so we first cleaned it with an earlier build of `chiptest`, as in step 1.*

| Step | What we did | What the board did |
|---|---|---|
| 2 | asked the cleaned board for its state | `await`, counter 0, no keys |
| 4 to 6 | set the board up, imported a test key of 2^21 leaves | key active, 35 signatures in reserve, next leaf 1048576 |
| 7 | attestation, source 1, target 2 | signed with leaf 1048576 |
| 8 | the same attestation again | the same signature, byte for byte; no new leaf |
| 9 | a made-up block at slot 32, then its payload envelope | signed with leaves 1048577 and 1048578; the VRF reveal verifies |
| 10 | `cheat`: 13 attempts to get a signature the rules forbid, and five proper requests in between | gave none of the 13, signed the five: `held 18, broken 0`. One of the 13 was a changed message followed by the right one; it refused the first and signed the second |
| 11 | reset by software | the marks are where the signed messages put them; next leaf 1048584, 27 in reserve, no anomalies |

Among others, the `cheat` step tries a second vote for the same target, a surround vote, a second block for a slot, a wrong fee address, an epoch above the ceiling, a message changed between the two halves of a request, a second randomizer count for a used leaf, and, after a restart, a conflicting vote and a second block once more.

**Who checked.** `solo-host`, our own program, verified each signature in steps 7 to 9 under the key's public key. It checked against the message the board returned, not against the duty we asked for, so this run doesn't show by itself that the board read each field correctly. No foreign checker and no beacon client took part.

**What this doesn't show.** Nothing about a loss of power, a coin cell, a second board, a cut in the middle of a write, or an attack on the chip. We didn't measure how long a signature takes.

**The image.** It was built from our working tree, before the comments were cleaned for publication, so its `build=` line says `7b22e0191`, which isn't a commit here. Built with one build id, that tree and this directory as first published give the same image, byte for byte.
