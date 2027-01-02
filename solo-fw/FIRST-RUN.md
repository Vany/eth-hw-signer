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

**Who checked.** `solo-host`, our own program, verified each signature in steps 7 to 9 under the key's public key. It checked against the message the board returned, not against the duty we asked for, so this run doesn't show by itself that the board read each field correctly. No foreign checker and no beacon client took part; both did later, see below.

**What these steps don't show.** Nothing about a loss of power, a coin cell, a second board, a cut in the middle of a write, or an attack on the chip. We didn't measure how long a signature takes.

**The image.** It was built from our working tree, before the comments were cleaned for publication, so its `build=` line says `7b22e0191`, which isn't a commit here. Built with one build id, that tree and this directory as first published give the same image, byte for byte.

## Later the same evening

The same board and image, again with public test keys.

### Without power: steps 12 to 14

The board was unplugged for about 15 minutes, without a coin cell. When it came back it said `frozen`, `CounterLost`, with the counter at 0 under records that were all still readable. It refused to sign (`BoardFrozen`), also after a software reset. After `wipe` and `provision` it refused the old key (`ActRefused`) and took a new one, which signed at leaf 1048576. Each answer was as RUN.md says.

### A local network with Teku, 20:36 to 22:17 UTC

Two Teku nodes, epochs of 8 slots of 12 seconds, the leanXMSS fork from genesis, and a stub in place of an execution client. Node A is our patched Teku: eight of its validators sign through our router and the board. Node B is an unpatched Teku of the same branch. What is in the chain was read from B. Replies, leaves and times come from our own logs.

| Run | What happened |
|---|---|
| votes | 33 votes of the 8 keys, all signed; epoch 2 final at B |
| blocks, short | 2 blocks of ours with their payloads in B's chain, final on both nodes. The executable consensus specs, run on B's blocks and states, give the same state roots, and refuse the block with a spoiled signature or a spoiled reveal |
| blocks, to slot 100 | 8 blocks of five keys with their payloads, 101 votes; 117 signatures, each on a leaf of its own |
| a byte of the block's signature changed on the way back | A's own check refuses the block; B never has it |
| the answer to a block lost | asked again 1.5 s later: the same signature, the same leaf |
| a changed node in the block's proof | the router refuses it; nothing reaches the board |
| router killed in the middle of a block | asked again: signed on the leaf that was already open |
| board reset by software between a block and its payload envelope | envelope and vote refused once, signed a second later, both in B's chain |
| Teku killed before it sends the envelope | the block is in, its payload isn't |
| envelope pays another address than the board was told | the board's rule refuses it (`WrongFee`) |

When nothing was disturbed, a block took 0.42 to 0.48 s from request to reply, an envelope about 0.1 s. We saw these times; it wasn't a measurement.

The router, the patch for Teku and the test network aren't published yet.

### A key made by pqkeygen

[pqkeygen](https://github.com/lidofinance/pqkeygen) (commit `d486b35`) made a trial key, a short one with 2^21 leaves, and signed its registration, which used leaf 17968. `pq-import` ([RUN.md](RUN.md)) put it on the board:

- The public key that the board shows is the one in pqkeygen's file.
- A vote, a made-up block and its envelope were signed at leaves 1048576 to 1048578. The Python of [lean-xmss-specs](https://github.com/ethereum/lean-xmss-specs), which shares no code with our programs, accepts all three under pqkeygen's public key and refuses a spoiled one. For the vote a small Python program of ours, apart from `solo-host`, also worked out the signed message from the duty.
- A vote for an epoch in which the key may have voted elsewhere was refused (`Slashable`). So was a second import to the same board, because it already held the key. The refusal that protects a second board, by the record of used leaves, has run only on the software model. `cheat` held 18 of 18.

Then eight more trial keys of pqkeygen, for the network above, became its eight validators on the board (22:42 to 23:01 UTC). pqkeygen's files were made for this network, and nothing in them was changed by hand. They held no registration and no earlier duty.

- **Below the start:** an imported key counts every vote up to the epoch after the import as possibly signed elsewhere. So the board refused the first 24 votes, three epochs of all eight keys.
- **From there on:** all 33 votes were signed. We looked for the 24 of whole epochs in B's chain, and all are there.
- **Blocks:** 8 blocks of five keys, with their payloads, stand in B's chain. The executable specs give the same state root for each. Both nodes finalized epoch 5, so our first three blocks are final.
- 49 signatures, each on a leaf of its own.

### Eight votes at the same moment, and a reset in the middle

Eight public test keys on the board behind our router, without Teku (23:23 to 23:25 UTC). A small program asked for a vote of each key at the same moment, and sent a request again the way our patched Teku does: the same bytes after a second, for at most a quarter of a slot. Nine times the board was reset by software at a chosen place in the work on the first, fourth or eighth key. Two more resets came at other moments: one to try another vote while a leaf was open, one before all eight votes were asked for again.

- **No vote was lost.** In the nine rounds and in the one without a reset, all eight were signed within 3 s.
- **No leaf was used twice:** 137 signatures on 137 leaves, and the board's own count agrees. The Python of lean-xmss-specs accepts each one over the message our program worked out from the duty.
- **Reset before the board gets the second half of a request (FINISH):** the same request, sent again, is signed on the leaf that was already open.
- **Reset after the board has signed, with the reply lost:** the same vote is signed again on a new leaf. The lost signature stays unused.
- **Another vote for the same epoch** was refused (`Slashable`), also while a leaf was open.

### A damaged log

We changed the board's log through the chip's own loader, while the counter and its registers kept their values, wrote the same firmware image again and started it (23:25 to 23:33 UTC). We had written down each answer beforehand, from the code. The board's state came as written each time. Once we had expected another refusal: with the newest manifest unreadable the board doesn't know its keys any more (`UnknownKey`).

| What was changed | What the board said |
|---|---|
| nothing | `ready`, with the same counter |
| the newest manifest erased | `frozen`, `Damage` |
| the newest key record erased | `frozen`, `Heads` |
| a manifest that names one record for two keys | `frozen`, `Heads` |
| an older log put back whole | `frozen`, `Damage` |
| the newest record and its manifest copied behind the log | `ready`; the next votes were signed on new leaves |
| one wrong byte in a key's newest record | that key is frozen (`KeyFrozen`), another one signs |

In the two `Heads` cases the board refused the vote we asked for. With its true log back it was `ready` again each time. At the end we erased the newest manifest once more and took the way out: after `wipe` and `provision` the board refused all eight old keys (`ActRefused`), and a new one signed.

These were changes to correctly written flash. A word that the chip itself can't read is something else, and we haven't seen one.

## 2 January: a full-size key made by pqkeygen

The same board and image, 00:11 UTC, without Teku. pqkeygen made a trial key of 2^32 leaves for a made-up test network. We wiped the board, set it up with epochs of 32 slots of 12 seconds and a fork version of our choice, and ran `pq-import`. The genesis time we gave it lies 470,000 epochs back (mainnet is near epoch 500,000), so that the key starts far from slot 0.

- **Caches:** the host read pqkeygen's two cache files, checked every node of them against the key's two roots, and built the part of the trees it needs: leaves 1048576 to 5242879 and about 8.4 million slots, 196 MB.
- **Signed:** a vote, a made-up block and its envelope, at leaves 1048576 to 1048578. The Python of lean-xmss-specs accepts all three under pqkeygen's public key and refuses each with a changed message. For the vote our small Python program also worked out the message from the duty.
- **Refused:** a vote for an epoch in which the key may have voted elsewhere (`Slashable`, by the board), and a block for a slot past the part that was built (by the host). `cheat` held 18 of 18.
- **On the software model beside it:** a second board was refused the same key, by the record of used leaves, and so were eight cache files that were changed, cut short, filled with random bytes or missing. No key files were written for any of them, and the model board got no key.

Nothing in this run was in a chain, and the key had signed no duty before.

**Not shown:** a loss of power during a write or during a run; a coin cell; a second board; epochs of 32 slots in a running network; blocks of many keys at the same moment; an outside builder's bid; any other client than Teku; a key that had really signed duties elsewhere; a full-size key in a running network, and what comes after the part of its trees that the host builds.
