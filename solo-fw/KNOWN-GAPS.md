# Known gaps

What this test firmware lacks, and what we know is wrong with it. We publish it with these open; none is fixed here. A `§` is a section of the [specification](../docs/specification.md).

## What it lacks

The firmware prints these nine lines itself, as `missing=` in its answer to `info`:

| Missing | What that means |
|---|---|
| protection of the key | the seed is stored with a stand-in for sealing. Whoever reads the flash has the key |
| the lock | the image never raises the chip's readout protection, so a debug probe can read and change everything |
| signed updates and refusal of older versions | the chip starts whatever was flashed last |
| the admin signature | every admin command is accepted, from any program that can open the USB port |
| sealed import | the key's seed passes through the host in the clear |
| key generation on the board | keys are made by the host program from a name. In the finished design an offline machine makes them (§5.3) |
| handover and receipts | a key can't be moved (§10.1), and the board signs no proof of what it holds |
| the board's certificate | nothing shows which board is answering |
| rebuilding a lost part of the public tree | if the host loses the key's tree, it has to make it again from the name |

The offline tool of §5.3 and §10.4 isn't written either. `solo-host` plays its part with fewer checks: for example, it orders a registration without proof that both boards hold the key.

## What nobody has seen yet

- **Only steps 2 to 11 of [RUN.md](RUN.md) have run on a real board,** once ([the first run](FIRST-RUN.md)). Untested there: the counter and its registers over a power cut, with and without a coin cell; a damaged flash word reported by the chip itself; the stack depth of FINISH and of a block; every timing.
- **The coin cell.** Whether the counter outlives an unplugged cable on a cell is read in the manual, not tried.

## Known faults

**One fault in RAM can get past the duty rules** (§7.4). The rules read the key's record, the ceilings and the fork schedule from RAM. They are checked when they are loaded and not again. If a glitch or a flipped bit changes them there:
- a lowered floor lets the board sign a slashable message. The record on flash stays right, but the signature is out;
- a raised ceiling lets it sign above the ceiling, and a later admin command can store the wrong ceiling for good;
- a changed schedule can let out a registration after the fork. The next ceiling command stores it for good, and if the mark of the leanXMSS fork was lost, the board then refuses every duty until it is wiped;
- a key wrongly turned to "sleeping" starts over at the first leaf of its range when it is recovered, on leaves it may have used.

A wrong message in RAM isn't caught either: the last check takes message and leaf as the record has them. That check does catch one fault in the digits or in the opened values, because it computes the digits again from the signature that leaves.

**An empty cell can leave a random counter.** By ST's list of chip errors (ES0499, 2.2.9 and 2.2.10), a supply that sags to between 0.1 and 0.7 V and comes back may not reset the counter and its registers, and then their content is unpredictable. The firmware assumes they read 0. A random counter should almost always stop the board, but this isn't worked through. Missing: the chip's supply monitor switched on, a checksum over the registers, and a reset of them at the start of a wipe (§4.2).

**The random-number generator isn't set up as ST had it certified.** The driver we use sets one of its registers differently, leaves another at its reset value, and sets one more bit in a third. Nobody has measured that combination. Only nonces come from it in this firmware.

**One unreadable flash word can stop a key for good.** If the word is unreadable only once, and just then the log is copied to a new segment, the key is stored as damaged. It goes on only from its sleeping copy.

**A reply doesn't name its request.** The host program therefore waits for 0.6 s of silence each time it connects. With many keys that can make the first votes after a restart late.

**A cut line in the host's transcript stops the key.** The host program keeps its own list of signatures. If the computer loses power while it writes a line, it refuses to go on until someone repairs the file by hand.

**Any program on the host can send the board to its loader.** The text `DFU` and a line end in one write does it, and a crash ends there too. That is meant for the bench.

**The USB ids `1209:0001`** are a shared pair for testing.

## Open in the design

- **The host's search** weakens the scheme by an amount that we estimated and no cryptographer has checked (§7.3).
- **Which leaf a duty takes may change.** The draft [ERC-8570](https://github.com/ethereum/ERCs/pull/2401) now ties leaves to epochs. This firmware counts up instead. With the draft's rule a key of 2^23 leaves would be too small for mainnet.
- **New validators after the switch** may need another signature by the leanXMSS key (draft EIP-8394). This firmware doesn't make it.
- **Network version.** The signed containers match consensus-specs v1.7.5. The state-root rule was checked on that version's own test blocks with a separate Python program, not with this firmware.
