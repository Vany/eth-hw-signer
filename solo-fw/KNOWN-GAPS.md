# Known gaps

What this test firmware lacks, and what we know is wrong with it. We publish it with these open; none is fixed here. This firmware follows our older design: a `§` is a section of the [specification as of 1 January 2027](https://github.com/Vany/eth-hw-signer/blob/033faa5410e82bb1f12a6ba21d90cbce14ad309b/docs/specification.md).

## Where it differs from today's specification

The [specification](../docs/specification.md) describes a new design since then. This firmware has none of it:

| Today's specification | This firmware |
|---|---|
| leaves follow the epoch, 16 for each; keys of 2^32 leaves (6.1) | counts leaves up inside a range; keys from 2^21 leaves |
| an oracle names the epoch, and the board stops a set time after its last word (9) | a fixed ceiling, which a command raises |
| keys come from a vault at each start, encrypted, and are gone without power (9.2) | keys stay in the flash |
| a lost board is replaced by setting up another one from the operator's safe (10) | a sleeping copy on a second board is woken |
| settings are fixed at a ceremony on an offline machine (5.2) | separate commands over USB, from anyone |
| two message formats built in, no fork date (7.1) | a fork schedule on the board |
| two commits per signature; after a restart an open leaf is burnt (6.3) | three commits; after a restart it goes on with the same leaf and message |
| a payload-timeliness vote is judged by its epoch, and no vote is signed twice after a restart (7.1, 7.5) | by its slot; the same vote is signed again at a new leaf |
| frames with a checksum and the request's number in each reply (7.6) | neither |
| the same signer as a program, on a computer without a board (10.4) | only a model of the board in memory, for the tests |

## What it lacks

The firmware prints these nine lines itself, as `missing=` in its answer to `info`:

| Missing | What that means |
|---|---|
| protection of the key | the seed is stored with a stand-in for sealing. Whoever reads the flash has the key |
| the lock | the image never raises the chip's readout protection, so a debug probe can read and change everything |
| signed updates and refusal of older versions | the chip starts whatever was flashed last |
| the admin signature | every admin command is accepted, from any program that can open the USB port |
| sealed import | the key's seed passes through the host in the clear |
| key generation on the board | keys are made by the host program from a name, or come from a keystore of pqkeygen. In the finished design an offline machine makes them (§5.3) |
| handover and receipts | a key can't be moved (§10.1), and the board signs no proof of what it holds |
| the board's certificate | nothing shows which board is answering |
| rebuilding a lost part of the public tree | if the host loses the key's tree, it has to make it again from the name. No command is made for doing that with a key of pqkeygen |

The offline tool of §5.3 and §10.4 isn't written either. `solo-host` plays its part with fewer checks: for example, it orders a registration without proof that both boards hold the key.

## What nobody has seen yet

- **The numbered steps of [RUN.md](RUN.md) after step 14 haven't run on a real board.** Steps 2 to 14 have, and after them a local network with a patched Teku, the second time with keys from pqkeygen; also eight votes at once with resets in the middle, and a damaged log ([what ran](FIRST-RUN.md)). Without a coin cell and unplugged for 15 minutes, the board lost its counter and froze, as it should. Untested there: a power cut in the middle of a write; the counter on a coin cell; a damaged flash word reported by the chip itself; the stack depth of FINISH and of a block; timing in any careful way.
- **The coin cell.** Whether the counter outlives an unplugged cable on a cell is read in the manual, not tried.

## Importing a key made by pqkeygen

`pq-import` takes trial keys of 2^21 to 2^26 leaves and trial keys of full size, 2^32, for a network of your own.
- **A full key ends early:** the host makes 2^22 leaves of its tree and 2^23 slots of its VRF tree, about three years at 12 seconds a slot. The board gets only those leaves, and after the last of those slots the key signs no block. No command makes the next part: the record of used leaves (EIP-8559) lists all the rest of the key as taken, so that no second board gets it.
- **Leaves are counted up from 2^20,** not taken by epoch as in [today's specification](../docs/specification.md) (6.1).
- **Opened on the host:** the keystore, its password and the seeds are in the host's memory, and the seeds cross USB in the clear.
- **All checks are the host program's.** The board obeys any admin command, so a hostile host can import the same seeds without any marks.
- **An old copy of the record of used leaves (EIP-8559), together with a new registry of imports, gets past the check for a second import.** Two boards would then use the same leaves. Keep no old copy.
- **Nothing checks the network's values:** slot time, slots per epoch, genesis time and the computer's clock. Wrong ones can put the key's first epoch too low, and then it can sign twice for one duty.
- **Nobody signs that record.** If the old signer signed something that isn't in it, the board can't know.

## Known faults

**One fault in RAM can get past the duty rules** (§7.4). The rules read the key's record, the ceilings and the fork schedule from RAM. They are checked when they are loaded and not again. If a glitch or a flipped bit changes them there:
- a lowered floor lets the board sign a slashable message. The record on flash stays right, but the signature is out;
- a raised ceiling lets it sign above the ceiling, and a later admin command can store the wrong ceiling for good;
- a changed schedule can let out a registration after the fork. The next ceiling command stores it for good, and if the mark of the leanXMSS fork was lost, the board then refuses every duty until it is wiped;
- a key wrongly turned to "sleeping" starts over at the first leaf of its range when it is recovered, on leaves it may have used.

A wrong message in RAM isn't caught either: the last check takes message and leaf as the record has them. That check does catch one fault in the digits or in the opened values, because it computes the digits again from the signature that leaves.

**An empty cell can leave a random counter.** By ST's list of chip errors (ES0499, 2.2.9 and 2.2.10), a supply that sags to between 0.1 and 0.7 V and comes back may not reset the counter and its registers, and then their content is unpredictable. The firmware assumes they read 0. A random counter should almost always stop the board, but this isn't worked through. Missing: the chip's supply monitor switched on, a checksum over the registers, and a reset of them at the start of a wipe (§4.2).

**The random-number generator isn't set up as ST had it certified.** The driver we use sets one of its registers differently, leaves another at its reset value, and sets one more bit in a third. Nobody has measured that combination. Only nonces come from it in this firmware.

**One unreadable flash word can stop a key for good.** If the word is unreadable only once, and just then the log is copied to a new segment, the key is stored as damaged. It goes on only from its sleeping copy. In today's design a new ceremony brings it back.

**A reply doesn't name its request.** The host program therefore waits for 0.6 s of silence each time it connects. With many keys that can make the first votes after a restart late.

**A cut line in the host's transcript stops the key.** The host program keeps its own list of signatures. If the computer loses power while it writes a line, it refuses to go on until someone repairs the file by hand.

**Any program on the host can send the board to its loader.** The text `DFU` and a line end in one write does it, and a crash ends there too. That is meant for the bench.

**The USB ids `1209:0001`** are a shared pair for testing.

## Open in the design

- **The host's search** weakens the scheme by an amount that we estimated and no cryptographer has checked (§7.3).
- **New validators after the switch** may need another signature by the leanXMSS key (draft EIP-8394). This firmware doesn't make it.
- **Network version.** The signed containers match consensus-specs v1.7.5. The state-root rule was checked on that version's own test blocks with a separate Python program, not with this firmware.
