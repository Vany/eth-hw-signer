[eth-hw-signer](../README.md) › Specification

# eth-hw-signer: specification of the leanXMSS signer

*1 January 2027.* This page says how to build the signer we call **SOLO**: one board signs for a key, and a second board holds a sleeping copy. It replaces our BLS specification, which is kept under the tag [`bls-design`](https://github.com/Vany/eth-hw-signer/tree/bls-design).

**Most of this has never run on a real board, and no outside person has reviewed it.** Each part carries one of these marks:

| Mark | Meaning |
|---|---|
| **[board]** | ran on the real board, in the [measuring firmware](../leanxmss-bench/) |
| **[model]** | written in our test firmware and tested on a software model of the board. Source: [`solo-fw/`](../solo-fw/) |
| **[board, once]** | as [model], and the same firmware also did it on one real board on 1 January 2027, with a test key and no loss of power: the [first run](../solo-fw/FIRST-RUN.md). Used only in the table below; further down such parts still say [model] |
| **[paper]** | designed, not written |

Parts of the design are still being decided. The text describes the version we hold today and says **under review** where it may change; section 13 lists those points.

| Part | Section | Status |
|---|---|---|
| leanXMSS signature with the search on the host | 7.3 | [board] with a test key; [board, once] with the record and the rules |
| Message parsing, duty rules, ceiling | 7.1 | [board, once]; the full set of cases [model] |
| Leaf record, rollback counter, rate cap | 6 | [board, once] for signing and a restart by software; power cuts, a full log and the cap itself [model] |
| VRF reveal, state root of a block | 8 | [board, once], for a made-up block; there the state root was not checked separately |
| Payload envelope of a self-built block | 7.1 | [board, once], for the same block |
| Proof of possession | 5.4 | [model], without the offline tool's checks |
| Sleeping copy, Recover, raise, release | 10 | [model], with unsigned commands |
| Admin orders: one-time numbers, signing times, fork schedule, ceilings, wipe | 5.1, 6.6, 7.1 | [model] |
| The admin's signature on those orders | 5.1 | [paper]; the test firmware doesn't check who sent an order |
| Defences against faults | 7.4 | the repeated computation, the check before release and the anomaly count are [model]; the rest [paper] |
| Sealed keys, encrypted import, board certificate | 5 | [paper]; the test firmware uses a stand-in that protects nothing |
| Moving a key, receipts | 10.1 | [paper] |
| Permanent lock, boot stage, signed update | 4, 9 | [paper] |
| Coin cell and its replacement | 4.2 | [paper] |
| Offline tool | 5.3, 10.4 | [paper] |
| Importing a key made by another tool | 5.5 | [paper], under review |
| Cluster | 12 | [paper], later |

**Words used.** A **leaf** is one of the one-time keys inside a leanXMSS key. A **duty** is a message a validator signs: a vote, a block and so on. **`M`** is the 40-byte message that gets signed: the 32-byte signing root and 8 zero bytes. **`R`** is the randomizer of a signature and **`c`** the count that leads to it (7.3). A key is **active** on the board that signs for it and **cold** where a sleeping copy lies. A key's **marks** are the highest slots and epochs it has signed; its **floors** are its marks and its next leaf. To **burn** a leaf is to mark it used without a signature. **Flash** is the chip's permanent memory. The **host** is the computer the board is plugged into. The **operator** owns the keys; the **admin key** is the operator's, kept offline.

---

## 1. The product

**Open firmware for a small board that you buy yourself.** We publish links to hardware that fits, signed releases and a guide. You buy the board and the coin cell, flash the firmware and lock the chip for good. We don't make, sell or ship hardware. None of the releases, the lock or the guide exist yet, so for now a board is for test keys only.

**For whom:** operators with tens or a few hundred validators on their own machines. A board works with 10 keys and holds sleeping copies of its partner's 10.

### 1.1 Parts

The prototype is built for this hardware. **The design isn't tied to one chip:** if the requirements change, or a more suitable chip turns up, we change it. We plan to test one that may be able to do the search of 7.3 itself. Section 4 keeps apart what the design needs and what this chip gives.

| Part | The prototype's | Note |
|---|---|---|
| Board | WeAct STM32U585CIU6 core board, 2 MB flash, 25 MHz crystal | stock. Two per 10 to 20 validators |
| Coin cell | 3 V lithium, CR2032 | keeps the rollback counter alive without USB power (4.2) |
| Cell holder | any CR2032 holder with two wires | goes to the header pins `VB` and `GND`. The board has no holder of its own |
| Cable | USB-C, data | |

One board with its cell and holder costs about $14. Check what arrives: the chip's marking, and a crystal of 25 MHz. Firmware built for another crystal runs the chip at the wrong speed.

Whichever chip it is, the product must work on a ready-made board that anyone can buy.

### 1.2 From parts to a working pair [paper]

1. Buy two boards, two cells from different batches and two holders.
2. On a clean computer that stays offline, run our installer. It checks the release's signature, erases and writes the chip, makes a trial update, erases the chip and writes the release again, reads everything back, and only then locks the chip (4.3). Until the lock, whoever controls that computer controls the board.
3. Fit the cell. Let the installer provision the board: it makes the board's own keys and stores your admin key.
4. Unplug the board for a minute, plug it back in, and check that it comes up unfrozen. This proves that the cell holds the counter. No key goes in before that.
5. Make the validator keys on the offline computer (5.3), each for both boards.
6. Plug the boards into their hosts, on separate power.
7. Register the keys once both boards have confirmed them (5.4).
8. Once the registrations are final and checked, or registrations have closed, enter the leanXMSS fork into each board's schedule, at least two epochs before it. Without that entry a board refuses every duty.

A board can't prove from a distance that it is genuine: there is no manufacturer's certificate behind it. That is why it is installed on a computer you trust.

### 1.3 What we don't build

A server, an enclave on a large processor, a hosted service, or a BLS signer. There is no threshold signing in SOLO, no aggregation and no sync-committee messages.

### 1.4 What it follows

- **leanXMSS:** [lean-xmss](https://github.com/leanEthereum/lean-xmss) `1ae5698`, with `formal/Scheme/Spec.lean` as the normative text: trees of height 32, 80 chains of 4 values (digits 0 to 3), digit sum 160, 20-byte values, 40-byte messages, 2 264-byte signatures.
- **Consensus:** consensus-specs `specs/izar` at `b756863`, PQ Orbit ([EIP-8558](https://eips.ethereum.org/EIPS/eip-8558)). We compared it with v1.7.5: every message the test firmware signs is unchanged, and the state-root rule of section 8 gives the right result on the 1 015 distinct blocks we took from that release's minimal-preset tests. That check was of the rule, not of the firmware.
- **Keys and registration:** [EIP-8483](https://eips.ethereum.org/EIPS/eip-8483) at `0c6b1c1a`. Leaves outside duties: ERC-8570 (a draft) at `db00ad6e`.

---

## 2. Threat model

**What is protected:** the signing seed `S`, the randomizer secret `prf` and the VRF seed `V`; each leaf's single use; and the validator's safety, meaning no slashable signature and no registration or exit the operator didn't order.

| Attacker | Can | Can't |
|---|---|---|
| **Root on the host.** The main case | send, drop, repeat, reorder and delay any request; choose every message; lie about the time; cut the board's power; keep old orders and replies and send them later | write the board's record or roll it back; read a secret; run code on the board; speed up its clock |
| **Someone with the board in hand** | all of that; glitch the supply and the clock; measure power and radiation | read or reflash a locked chip. We add defences (7.4) and claim no immunity |
| **The operator, by mistake** | give one key to two boards as active; call a live board dead; restore an old backup of the offline tool | section 10.4 |

What follows from the first row:
- **The board's own record is the only guard.** The chain accepts a signature at any leaf, so nobody else would notice a second use.
- **There is no remote "freeze" command.** It would travel through the host, and a hostile host would drop it. What stops a compromised host is unplugging the board, moving the key through a clean host, or letting the ceiling run out (7.1).
- **The host can always deny service.** It can stop or delay signing, block a key up to its ceiling by having it sign far ahead, waste leaves and wear within the caps, and choose what a vote says within the slashing rules. The board has no view of the chain.

**Outside the model:** a compromised offline computer during installation or key making; a stolen release key; a laboratory that opens the chip; a break of Keccak or leanXMSS. Whether a person who can touch the board without laboratory tools (take out the cell, for example) belongs inside is **under review**. In today's design taking out the cell only stops the board.

---

## 3. Invariants

Every rule below serves one of these.

- **I1. One message per leaf.** The board opens one-time values at a leaf at most once, for one message and one codeword. This covers every kind of signature. One reused leaf may let anyone forge any message of that key.
- **I2. Record first.** Before any one-time value is computed for a signature, the board's own flash says that the leaf is used and names the message. Nothing outside the board can write or lower that record.
  - Two checks compute whole one-time keys with no message and so without a record: the check of one leaf at import (5.2), and the rebuild of a lost part of the public tree (section 11). Only public values come out of them. Both need an admin order. I2 doesn't cover a fault or a power trace during those two.
- **I3. Floors only rise.** An import or a recovery never starts a key below a point that an attacker could have lowered.
- **I4. Safe duties only.** The board computes the signing root from the parsed message. It refuses slashable messages, other networks, duties before the switch to leanXMSS, and registrations without an admin order.
- **I5. Secrets stay inside.** `S`, `prf` and `V` exist in the clear only on the board, during one operation, and are then wiped. A one-time value leaves only as part of a signature the board has verified.

---

## 4. The board

### 4.1 What the design needs, and what this chip gives

The left column holds for any chip. The right column, and with it 4.2, 4.3, the sizes, registers and flash life in 6.5, and every speed and time given for the board, are for the prototype's STM32U585.

"By the manual" means ST's RM0456 Rev 7 and DS13086 Rev 10. We have read it there and not tested it on silicon.

| The design needs | The STM32U585 gives |
|---|---|
| Flash that only our firmware writes, with error detection and enough erase cycles for the log of 6.5 | two banks, 8 KB pages, 16-byte words with ECC. By the manual 100 000 erase cycles on up to 32 pages per bank, 10 000 elsewhere |
| A sealing key that is unique to each device and that software can't read. Any way to erase or roll back the flash from outside our firmware must destroy or change it | the SAES engine with the chip's hardware key. By the manual that key is **the same on every chip** at readout protection level 0, and nothing we read says that going back from level 1 to 0 changes its secret. So we rely on sealing only at level 2 |
| A permanent lock | readout protection level 2 with no unlock key set. By the manual there is no way back |
| Only firmware signed by us runs, and never an older version | our own boot stage (section 9) [paper] |
| A rollback counter outside the flash. It keeps its value without USB power, only our firmware can step it, and nothing can set it or step it back. If it is ever reset, it must land below 2 | the 32-bit monotonic counter `TAMP_COUNT1R`. Only upward, one step per write. It lives on the coin cell when USB power is off |
| A crystal clock the host can't speed up, at most 100 ppm fast | the 25 MHz crystal. It measures uptime, not the time of day |
| A random source | the chip's generator. Its settings and tests are [paper] |

### 4.2 The coin cell [paper]

The counter resets to 0 when USB power and the cell are both gone. A board can't tell that from somebody putting back old flash contents, so it stops.

**The rule: a board whose cell ran out while the power was off is finished with its old life.** You replace the cell and initialise the board anew: a wipe, new board keys, a new certificate. There is no reduced mode without the cell.

- **What it costs today:** the wipe erases the board's keys. Its 10 active keys go on from the sleeping copies on the partner board after about 60 to 90 days of silence (10.2). The partner's 10 keys keep signing but have lost their sleeping copies. If both boards of a pair stop this way, all 20 keys are lost. Whether a board may keep its keys through this is **under review**.

**Planned replacement, before the cell is empty.** By the manual and the board's schematic, the counter runs from USB power while that is on, so changing the cell under power keeps the counter.
1. Measure the cell at the `VB` pin, with USB power on.
2. At 2.7 V or more, move the cable from the host to a plain USB charger, so that a hostile host can't cut the power halfway. Moving the cable relies on the old cell. Below 2.7 V leave the cable where it is. A power cut while the cell is out means a new initialisation.
3. Change the cell. Measure again at the pins `VB` and `GND`, not on the cell, which also shows a bad contact.
4. Cut USB power for a minute, restore it, and check the board's state by a signed request (10.1). The host could lie about it.

**The board can't warn you.** On this board the chip sees the supply behind a diode, not the cell. So measure once a year. By our estimate, not tested, a fresh cell outlasts the board's two years of service (6.5); replace it early if it measures below 2.7 V. Never change both boards of a pair on the same day: do the second after the first has passed step 4. Use cells of different batches.

**A chip erratum.** ST's ES0499 (2.2.9, 2.2.10) says that a supply that sags to between 0.1 and 0.7 V and comes back may skip the reset and leave unpredictable values in the counter and the registers beside it. The finished firmware has to turn on the chip's monitor for that supply (`MONEN`), keep a checksum of those registers, and reset that whole area when a board is initialised anew. Where in the steps of a wipe (6.6) that reset goes is open. The test firmware does none of this yet.

### 4.3 Locking [paper]

A board that will hold a mainnet key is provisioned only after it is locked. The order:
1. erase the whole flash;
2. reset the backup area, so the counter reads 0;
3. write the boot stage and the release, and set the option bytes: boot address, no bank swap, write protection for the boot stage, no unlock key. TrustZone can be turned on only here; whether we do is open;
4. go to level 1, provision with a throw-away admin key, and make one real update;
5. clear the write protection, go back to level 0, which erases the chip, and repeat steps 1 to 3, so that nothing of the trial stays. Only in this second pass are the write protection and, with TrustZone, the boot address locked;
6. read back the whole flash and every option byte, and compare them with the release;
7. set readout protection level 2. **This can't be undone by anyone;**
8. fit the cell;
9. provision;
10. unplug for a minute and check.

Steps 1 and 2 matter because raising the level erases nothing: old records or an old count would stop the locked board for good. Everything up to step 6 is rehearsed on a board that stays unlocked.

**Unlocked boards are for test networks.** The firmware records the level at which it was provisioned, and its certificate names it. A board running at another level than its record says freezes. An unlocked board refuses keys whose network is mainnet, and the offline tool and other boards refuse to send it one.

---

## 5. Keys

### 5.1 What a key and a board consist of

**Each key has:**
- the seed `S` (32 random bytes), from which the public key (40 bytes: `P` and the tree's root) and `prf` follow;
- its size `b`: the key has leaves `0` to `2^b − 1`, with 21 ≤ b ≤ 32;
- its **leaf range** `[lo, hi)`: the only duty leaves this copy may use;
- the VRF seed `V`, independent of `S`, and its public root;
- its network: `genesis_validators_root`, chain id and genesis time, sealed at import and never changed;
- a rate allowance (6.4).

`S`, `prf` and `V` are sealed as three separate items, so an operation opens only the one it needs.

**Each board has:**
- **The admin public key,** set when the board is provisioned. Everything that changes settings or moves keys needs the admin's signature. Proposed scheme: ML-DSA-65.
- **Its own identity key and transport key** (X-Wing, a post-quantum hybrid), made on the board and certified by the admin key at the same sitting. X-Wing is the transport key's scheme; for the identity key we propose ML-DSA-65.
- **The fork schedule:** an append-only list of `(epoch, fork version, slot length, slots per epoch, switches to leanXMSS or not)`. Entries come only from the admin. The board refuses an entry whose version it already has, whose epoch isn't above all others, or that doesn't carry the hash of every entry before it. It also refuses a second entry that switches to leanXMSS. An entry is never changed or removed. An epoch must last at least 96 s. The domain of a message comes from this schedule at the message's own epoch, never from the request. The operator enters a fork only when its date is fixed in released clients.
- **Up to 20 keys** in any state, and up to 64 tombstones (5.3).

**Admin orders.** Each order names the board, a number the board issued (a **nonce**), and the time the operator signed it.
- Nonces are 256 random bits, live in RAM only, at most 32 at a time, and work once. A restart cancels them all. A nonce issued for a handover is good only for that, and any arrival of a key on the board cancels those.
- **The time rule.** The board keeps in RAM the signing time of the last order it took. It refuses an order signed earlier; an equal time passes. A refusal uses up nothing. So once a later order has been taken, a withheld older one is dead. If the host delivers nothing newer, only a restart ends the old order.
- The offline tool signs every order with a later time than the one before, for any board. Only the orders of one key-making sitting share a time.
- **A refusal proves nothing.** Replies to orders come through the host and aren't signed. Before the tool signs the next order for a key it reads the board's state from a signed request (10.1).

### 5.2 Checks at every key's arrival

- 21 ≤ b ≤ 32, checked before any hashing.
- `P`, computed again from `S` and `b`, must match. The root is checked with one leaf: the board computes that leaf from `S` and climbs to the root by a path the host supplies.
- `2^20 ≤ lo < hi ≤ 2^b`.
- The board can't see whether the same seed is used elsewhere. That is the offline tool's job.

### 5.3 Making keys offline [paper]

**Keys are made on a computer that stays offline.** Our tool draws `S` and `V`, builds both trees, and encrypts the key twice: for the board that will sign, and for the board that will hold the sleeping copy. It checks each board's certificate first. After the sitting it deletes the secrets, so no copy exists outside the boards. That last point is a claim about our tool; no board can check it. Making a key on the chip itself would take about 11 days, so we don't.

**Leaf ranges.** Each copy of a key gets a range of its own, so two copies never share a duty leaf, even if both sign by mistake. With b = 23 a key has 8 388 608 leaves:

| Leaves | For |
|---|---|
| `0` to `31 743` | registration (5.4) |
| up to `2^20` | not used |
| `2^20 + i · 2 446 677`, each 2 446 676 long, `i` = 0, 1, 2 | the working board; its sleeping copy; an optional second sleeping copy on a third board |

One range lasts about 9.9 years at the full rate cap, and half of that if a fork halves the epoch. The size and the range rule are **under review** (section 13): the same ERC-8570 draft that we follow for registrations ties duty leaves to epochs, and a mainnet key of this size would then end in 2027.

**Rules of the tool.** A range is given to one copy, once. A "new key" order is signed once per key, ever. Either may be repeated only for the same board, after the first order has provably ended without effect.

**The import on the board.** One commit, written last and read back before the key can be used: the sealed items, the key's first record, its ceiling, and a tombstone.

**Where a key starts.** A sleeping copy that is started, by a recovery or a handover, starts at the `lo` of its own range. If this board's tombstone names a leaf above that `lo` and not above `hi`, it starts there instead. Any other arrival starts at the highest of: its range's `lo`, the leaf named in the handover, and the leaf in this board's tombstone if it lies between `lo` and `hi`, `hi` included. The board refuses an arrival whose start isn't below `hi`, or whose range overlaps that of a sleeping copy of the same key on this board.

**Tombstones.** The board keeps a short record of every key it has held: the hash of the public key, the last floors, and `s_in`, the number of the commit by which the key last arrived. They survive a wipe. A new-key import of a key with a tombstone is refused. `s_in` identifies one **stay** of the key on the board; orders name it, so an old order can't hit a later stay.

**Receipts.** After every import, sleeping copy, handover and recovery the board signs a receipt with the key's state, range, floors, ceiling and `s_in`, and the hash of the order that caused it.

### 5.4 Registration, and the time before the switch

Before the switch to leanXMSS the board imports keys, signs each key's registration, gives out public data, and refuses every duty. With no leanXMSS entry in its schedule it refuses them all.

**The proof of possession** of EIP-8483:
`keccak256(domain ‖ chain_id ‖ bls_pubkey ‖ xmss_pubkey) ‖ 8 zero bytes`, where the domain is `keccak256("leanXMSS validator registration proof of possession v1")`.
- It needs an admin order that names the key, its `s_in`, the chain id and the BLS public key. The board computes the message and the leaf itself, by ERC-8570, from leaves `0` to `31 743`.
- The board does the search for this one signature itself: 7.4 s on average, 34 s or more in the slowest 1 %.
- The leaf is spent when the order is committed. A restart loses the search, and the next try takes a new order and a new leaf. A key has four tries.
- **The board has no clock.** It judges "before the switch" by the signing time of the last order it took. So an order signed before the switch and held back by the host can still be carried out after it. Such a proof uses a leaf no duty uses.
- With no leanXMSS entry in the schedule a proof passes whatever its date, so the tool orders none once registrations can no longer be processed. If the switch is postponed after the entry was made, proofs still stop at the old date.
- A copy woken by a recovery never signs a registration.

**First the copy, then the proof.** The tool orders a proof only once both boards have signed receipts for the key.

**The proof doesn't cover the VRF root or the sweep threshold.** A wrong root in the registration would mean that the validator can never propose, and after registrations close nothing repairs it. So the request is built from the offline computer's data, never from the host's, and the operator compares the registration on chain with the offline copy, field by field, through a node that isn't the signer's host. A registration must be processed and final before registrations close, which is planned to happen ahead of the switch.

**New validators after the switch: under review.** Current drafts (EIP-8394) ask a new validator to sign one more proof with its leanXMSS key. This design gives no proof after the switch, so keys have to be registered before it.

### 5.5 Importing a key made by another tool [paper], under review

Lido asked for this: a key made by pqkeygen, in an ERC-8519 keystore with its EIP-8559 record of used leaves.
- **If the key has signed elsewhere, stop that signer for good first,** and only then export its record. If the record names an epoch above the key's first ceiling, the import is refused.
- **The offline computer opens the keystore,** not the host. It checks both trees against the public key and the VRF root, then encrypts the key for two boards as in 5.3.
- **One key, one import, ever.** The board can't tell whether someone else still signs with that key.
- **The board uses only leaves the record doesn't list.**
- **The record isn't authenticated,** so votes start above both its last epochs and the current epoch. That costs a few epochs of duties. If the old signer was made to sign further ahead and the record doesn't show it, our board could still sign a conflicting vote. So moving a key away from a host you no longer trust isn't safe.
- **The board doesn't sign such a key's registration;** pqkeygen has done that. The registration is sent only once both boards have signed receipts.
- **Trial keys.** pqkeygen suggests 2^20 leaves for trials, below the smallest size this design accepts (5.2). The test version will have to allow that size, for test networks only.
- **Copies exist outside our boards,** in the keystore and the mnemonic. Nothing said here about "no copy outside the boards" applies to these keys.

---

## 6. Leaves and the record

### 6.1 Which leaf

For a duty the board takes `next_leaf` and moves it up by one. The host never names a leaf. A leaf taken and not signed is burnt. At the end of its range the key stops on this board.

### 6.2 What the board stores

**Per key,** about 480 bytes:

| Field | Rule |
|---|---|
| `next_leaf`; the vote's last source and target; the last slot of a block, of proposer preferences and of a payload-timeliness vote; the anomaly count and its base | only rise |
| last signed `M` of each duty type | written in the first commit, before the signature. A new block empties the envelope's |
| the entry in flight: leaf, `M`, first randomizer `R0`, state | `open` → `committed(c)` → `used`, never back |
| registration leaves used, at most four | only added |
| fee recipient, and the time of the order that set it | the later order wins |
| state: active, cold, frozen or retired | |
| rate allowance, `s_in`, the `recovered` flag, format version, CRC | |

**Per board:** the fork schedule, the ceiling of each key, the tombstones, the board's own keys and certificate, and the level it was provisioned at.

**The manifest.** Every write is one or more records and then a manifest that lists the address and number of every current record. A record counts only if the newest verified manifest names its address. Nothing found by scanning is ever used to sign.

**Damage is never read as "empty".** An unreadable word in one key's record freezes that key. One in the board's own records or in the manifest freezes the board. Anything written after the newest manifest is an unfinished write and is skipped.

### 6.3 Order of writing

1. Check the request against the record, the duty rules, the ceiling, the rate cap, and the path of the next leaf to the key's root. A refusal changes nothing.
2. **Commit** the record: the leaf is taken, the floors move, the allowance is charged, the entry names leaf and message. The write routine compares the new record with the stored one before it writes, and again with what it reads back: the entry must name exactly the stored next leaf, and no floor may fall.
3. Open `prf` only. Compute `R0 = first 20 bytes of Keccak-256(prf ‖ P ‖ frame ‖ M ‖ leaf)`, where `frame` is the constant that `Spec.lean` puts there. Do it twice, on separate code paths. Compare. Wipe `prf`.
4. **Commit** `R0`, then give it to the host.
5. Only then may anything for this signature touch `S`.

Power lost before step 2 is complete: nothing was used. After it: the leaf is used, and if no signature follows, it is burnt. A key has one entry in flight. A new request that passes all checks burns an open one.

### 6.4 The rate cap

Each key may use **3 leaves per epoch, with a burst of 35.** The allowance refills by the board's own crystal, is stored with every commit, and gains nothing from a restart or from time spent without power. It bounds how fast a hostile host can use up a range and wear the flash. A key that spent its allowance just before a restart waits up to 128 s. Both numbers are fixed for the product: an update with other values is refused.

### 6.5 The log in flash

- **Region:** 512 KB in four segments of 128 KB, on the chip's most durable pages. Three rotate, and one stays erased for a wipe.
- **A write is not trusted until it is read back.** By the manual, a word caught by a power cut may read as blank, valid or damaged, and may change later. So the flash alone never says where the log ends. Four registers that live on the coin cell do:

| Register | Holds |
|---|---|
| `NEXT` | the first word that no write was ever started on. It moves before a write begins, so a word a power cut may have touched is never written again |
| `LAST` | the newest manifest that was written and read back. Only when it is set does a commit exist |
| `SEG` | each segment: erased, used, or must be erased |
| `CUTS` | how many writes were cut |

- **When a segment is full,** the current records are copied to the next one and read back, a new manifest is committed, and only then is the old segment erased. We estimate 0.3 s, about once in 37 signatures.
- **Waiting after cut writes.** A start that finds `n` cut writes accepts no new write for `2^n` seconds, at most 600. Ten minutes of uptime clear the count. An honest site waits 2 s after a cut that hit a write. Without this rule a host that cuts the power every second would wear the flash out in about a year.
- **Erases that could repeat** wait for ten minutes of uptime and a pause in requests, at most one per segment and start.

**Life of the flash, estimated:** about 4.5 years with 10 active keys at the full rate cap, 2.2 years with 20; about 13 and 6.5 years in honest use. A hostile host that only cuts the power needs about 1.9 years, and about one year if it also drives 20 active keys at the cap. The operator would see missed duties from the first day.

**A board's service life is two years.** After that its keys go to a new board with a new cell. The estimates above leave room for that unless a hostile host wears the flash out by cutting the power: that takes about 1.9 years by itself, and about one together with 20 active keys at the cap. **Open:** a planned move (10.1) takes the active keys along, but this version can't make new sleeping copies (10.3), so replacing a board costs its partner's keys their second copy.

### 6.6 The rollback counter

`live` is the value of the hardware counter. Every commit's records carry `A_rec = live + 1`. After the record and its manifest are written and read back, and `LAST` names the manifest, the counter goes up by one. Only then does anything leave the board or touch `S`. The offset `O` is 2, so a working board's counter never equals a reset one.

**At every start, and before every commit, in this order.** `W` is the record of the newest manifest: the one `LAST` names, or the newest complete one a scan finds if `LAST` is 0.
1. Nothing written: if `live ≤ 2`, a fresh board, which waits to be provisioned. Otherwise freeze.
2. `W` is the record of a wipe and `live ≤ A_rec`: finish the wipe, then wait to be provisioned. If `LAST` is 0, do this only when no identity record of the board can be read; otherwise freeze, and the admin orders the wipe again.
3. `LAST` is 0, or `LAST` names something unreadable, or `live < 2`: freeze.
4. Compare `W`'s `A_rec`. `A_rec = live`: go on. `A_rec = live + 1`: the power went between the record and the counter; raise the counter and go on. `A_rec < live`: older flash was put back; freeze. `A_rec > live + 1`: the counter was lost; freeze.
5. Every address in the manifest must hold the record it names, and the lock level must be the recorded one. Otherwise freeze the board. A damaged record of one key freezes only that key (6.2).
6. Accept.

**A frozen board signs nothing and commits nothing.** The way out is a **wipe**, ordered by the admin:
1. choose a counter value above everything the store shows, including what its unreadable words may hide;
2. write one record with the tombstones, the next admin key and that value into the spare segment, read it back, and set `LAST`;
3. raise the counter to that value;
4. erase everything else, sealed keys included.

A wipe that is cut after step 2 continues at the next start. The board is then provisioned anew, with new keys of its own, so nothing sealed or addressed to its former self works any more.

**If a wipe can't be verified,** because the board's own record is unreadable, a locked board is scrap.

---

## 7. Signing

### 7.1 What the board signs, and the rules

The host sends the message's fields and names the key. The board checks the type against a fixed table, takes the domain from its own network and schedule, and computes `M`. It never signs a hash from the host.

| Duty | Rule, beside the ceiling and the rate cap |
|---|---|
| Attestation | source not above target; target strictly above the last one; source not below the last one |
| Block | slot strictly above the last block's |
| Proposer preferences | slot strictly above the last ones'; the fee recipient is the one the admin set |
| Payload-timeliness vote | slot strictly above the last one |
| Payload envelope of a self-built block | below |
| Proof of possession | section 5.4 |

- **Epoch floor:** a block, preferences or a payload-timeliness vote in an epoch below the last vote's source is refused. An honest duty never is. This keeps slot duties apart after a recovery, which sets epoch marks only.
- **The same message again** is allowed: a message whose `M` equals the last one of its type is no conflict (7.5). For the envelope the rule below says it.
- **Everything else is refused:** builder bids, builder registrations, aggregates, sync messages, exits. In the current Izar specification exits are requested from the withdrawal address.

**The ceiling.** A key signs nothing above its ceiling epoch. The admin sets it at import and extends it, 90 days ahead, renewed monthly. It never falls. Without a ceiling a key signs nothing. It limits how far ahead a hostile host can have a key sign, and so how long a recovery has to wait. An operator who forgets to renew stops signing at the ceiling.

**One board holds the right to a longer ceiling.** For every key the offline tool records which stay is the **holder**, and it signs an extension or a handover only for that one. The holder changes in two ways:
- by a handover, once the new board has shown it has the key, but only if the stay it left is still the holder at that moment and the tool has signed no other arrival of this key on the new board since. Otherwise only the second way is open;
- by a recovery or a raise, once the new board has shown that its vote marks lie above `C_max`, the highest ceiling the tool ever signed for that key, for any board, delivered or not.

So two boards never cast conflicting votes, whether the old one is dead, hidden or was wrongly given up: the old one can't sign above `C_max`, and the new one can't sign at or below it. This holds if the tool's record is right (10.4).

**Fee recipient.** Each key has one, set by the admin. Preferences that name another are refused, and with none set all are. In a block the board sees only the hash of the payload bid, so **a hostile host can choose a bid that pays someone else.**

**Payload envelope.** When a proposer builds its own payload, Izar wants a second signature by the same key. The board signs one envelope per block:
- only for the block it signed last, recognised by the block's signing root;
- only if the payload's fee recipient is the admin's. The host sends that address with its four sibling hashes in the payload's tree, and the board folds them itself;
- the same envelope may be repeated, another one for that block is refused;
- the board writes the builder index, the block's root and its parent's root itself.

The host needs two leaves in the allowance for such a proposal. A recovery, a move or a raise between block and envelope leaves that block empty.

### 7.2 The board searches: registrations only

The board tries `c = 0, 1, 2, …` with `R = (R0 + c) mod 2^160` until the 80 digits of `Keccak-256(R ‖ P ‖ root ‖ frame ‖ M ‖ leaf)` add up to 160. Then it opens the one-time values, verifies the result and releases it, as in steps 5 and 6 below. The output must be byte for byte what `Spec.lean` gives for the same key, leaf and message.

### 7.3 The host searches, the board checks: every duty

**BEGIN.** The host sends the message, the leaf's hash and its path. The board runs 6.3 and returns the leaf, `R0` and `M`. The host needs `M` for the search, and for a block it can't compute `M` itself.

**Search.** The host looks for the smallest `c` whose digits add up to 160. This needs no secret.

**FINISH.** The host sends the leaf, the `M` it used, and `c`.
1. There must be an open entry for this leaf with a recorded `R0`. If its path is gone from RAM after a restart, the board asks for the same BEGIN again.
2. The host's `M` must equal the recorded one. If not, a plain refusal: the entry stays open.
3. `c` must be below `2^21`; if not, a plain refusal. The digits from the **recorded** `M`, leaf and `R0` must add up to 160; if not, refuse and count an anomaly.
4. **Commit** `c`. From now on no other `c` is accepted for this leaf.
5. Compute the digits again from the record, compare, open `S`, compute the 80 values, wipe `S`.
6. Compute the digits a third time, from the `R` in the finished signature. Complete all 80 chains by these, and climb to the key's root. Only if that gives the right root does the signature leave.

**What this costs in security.** A hostile host may choose among about 25 valid `c`. By our own estimate that leaves about 153.5 bits at the leaf that suits the attacker best, where the standard signer has 159. That is a loss of about 5.5 bits; counted from the full 160 bits of the hash, the loss is 6.5. The estimate ignores quantum attacks and covers a single full-size key, while an operator has many, and ours have fewer leaves than the scheme's maximum. The published formal proof covers only signers without this choice. **An outside cryptographer has to review it before we recommend mainnet.** If the review finds it unsafe, we have no fast enough fallback on this chip.

### 7.4 Faults and side channels

These are defences, not guarantees.
- **Anomalies.** A `c` below `2^21` whose digits don't add up, two computations that differ, or a failed verification counts as an anomaly and costs one unit of allowance. After four the key freezes until an admin order. A correct host causes none.
- **The check before release** catches one fault in the digits, the opening or the completion. The signature is also masked with a value that is neutral only if the computed root is the right one.
- **Not caught today:** a fault that changes `M`, a floor, a ceiling or the schedule in RAM before the duty rules read it. One such fault could let out a slashable signature. A fault that turns an active key into a cold one, followed by a recovery, could start it again on used leaves. Before the product this needs an answer; we plan to have the rules read these values from flash again and judge twice. [paper]
- **Secrets can be exercised without limit** by repeated requests and restarts: `V` at every BEGIN of a block, `prf` once per restart at the right moment, and `S`, for one hash, at every signed request that shows a cold key. We make no claim about what a power trace of that gives.

### 7.5 Lost replies and repeated requests

The board recognises a repeat by `M`, never by a request number.

| When | Same message | Another message |
|---|---|---|
| the signature is still in RAM | the same signature again; no leaf, no write | the normal path |
| after a restart, if the leaf isn't open | signed again at a **new** leaf | the normal path |
| between BEGIN and FINISH | the same leaf, `R0` and `M` again | if the rules allow it, the open leaf is burnt |
| FINISH repeated | same `c`: the same signature, if still in RAM | another `c`: refused |

**A used leaf is never opened again,** not even for the same message.

### 7.6 What the host talks to

The board speaks a framed protocol over USB. Today's byte format is in [`wire.rs`](../solo-fw/parts/api/src/wire.rs) of the test firmware; it will still change.

| Group | Requests |
|---|---|
| Signing | BEGIN and FINISH for each duty; collect a proof of possession |
| Reading | board state and version; a key's state; a nonce; the signed request of 10.1 |
| Admin orders | provision, import, sleeping copy, handover, recover, raise, extend ceilings, set fee recipient, add a fork, unfreeze, release a slot, sign a registration, wipe, update |

Refusals come in three kinds: **never retry** (a duty rule, a used leaf), **locked** (a frozen board or key, a retired or sleeping key), **retry later** (no allowance, a missing path, a wait of 6.5). The host must send BEGIN and FINISH for one key one after the other.

The [remote-signing API](https://github.com/ethereum/remote-signing-api) draft covers only leanXMSS attestations so far. For blocks we use our own extension and will follow what the API adopts. On a local network a patched Teku signed through the software model, and a second, unpatched Teku accepted its blocks and votes. That network used consensus-specs from before v1.7.5.

---

## 8. Blocks and the VRF

Each proposal carries a VRF reveal. It leaves the board **only together with the signature on its block.** Because the reveal is part of the block and of the state after it, the host can't compute the block's root, and the board does:

1. The host sends the slot, proposer index, parent root, the roots of the other six body fields, the old RANDAO mix, 25 hashes from the state's tree, and the reveal's 22 upper path nodes.
2. The board computes the slot's reveal from `V`, climbs to the VRF root, and wipes `V`.
3. It computes the body root with the reveal in place.
4. It computes the state root. The state holds the reveal in two places: this epoch's RANDAO mix, `sha256(old mix ‖ reveal[0] ‖ 02 00 00 00)` with `reveal[0]` the first of its 33 values of 40 bytes, and the body root in the latest block header, whose own state-root field is 32 zero bytes there. The board writes both leaves itself and joins them with the 25 hashes. Places and depths are constants of the firmware; the host names none.
5. It computes `M`, applies the rules, and goes on with 6.3.

**The 25 hashes, in order,** each group from the leaf upward: 16 for the entry inside `randao_mixes` (index: epoch mod 65 536); 4 for that field (index 8 in its group of 16); 2 for `latest_block_header` (index 3 in its group of 4); the root of `genesis_time`; the rest of the state's fields, `sha256(root of places 21 to 84 ‖ 32 zero bytes)`; the state's field mask. The board joins: the group of 16 with the rest; the group of 4 with that; `genesis_time` with that; that with the mask.

**A false hash** from the host gives a block the network refuses, never a second signed block for the slot: `M` is recorded first, and another `M` for the same slot is refused.

**What the host needs:** a beacon node that processes the block with an empty reveal and hands out the 25 hashes, and a validator client that sends them. Both are patches today.

---

## 9. Restarts and updates

- **Restart:** the board runs the start procedure of 6.6. Nothing else is rebuilt. The public tree of each key lives on the host, about 336 MB at b = 23, with about 320 MB of VRF nodes.
- **Clock changes on the host** have no effect: no leaf and no duty rule reads the host's time. The times the board knows come from signed admin orders.
- **Updates** [paper]:
  - A small boot stage of our own, write-protected and never changeable once the board is locked, checks the release's signature and starts one of two image slots. It has no USB. Proposed release signature: SLH-DSA-SHA2-128s.
  - The running firmware writes the new image to the other slot under an admin order that names the image's hash. The new image gets one trial start and goes back to the old one if it doesn't confirm itself.
  - Older versions are refused. The record and the keys stay. An image that can't read the record refuses to start rather than starting empty.
  - **Known gap:** as designed now, a hostile host that keeps cutting the power during start-up could use up the boot stage's log within hours. A fix is designed and not yet checked. No board is locked before it is.
  - On a locked board a failed update has no other way in, so every update path is rehearsed on real boards first.

---

## 10. Moving a key and losing a board

### 10.1 A planned move [paper]

The old board works. The move has no silence.

1. The new board signs a **request**: its identity, a random number from the offline tool, a nonce of its own and one of the old board's, the key's state there, its leaf range, floors and ceiling, its `s_in`, the signing time of the last order the board took, and the hash of its fork schedule.
2. The admin orders the handover on the old board. It refuses if the key isn't active there or the new board would refuse the result.
3. The old board **retires the key first,** in flash, and only then releases the encrypted key and a signed statement of its final record: next leaf, range, floors, ceiling, fee recipient, and the new board's identity, its nonce and its `s_in`.
4. The new board checks that the statement is signed by a board whose identity its own admin key certified. It accepts only under an admin order over the same nonce, only if the statement names this board and this stay, and only once. It takes each mark at the higher of the two values, and the starting leaf by 5.3. It signs a receipt.

If the new board only lost its nonce to a restart, the old board may hand over again, to the same board, at most three times. It refuses a repeat if the new board's `s_in` for the key has changed since the first request: the key has then already arrived there. If the new board has to be wiped first, it has a new identity and is refused; the key then goes on from its sleeping copy.

**One arrival at a time.** The tool signs no second arrival for a key or a target board until the first has ended: by a receipt, by the time rule, or by unplugging the boards concerned.

**A raise** [model] moves a key's vote marks up, by an admin order, and ends everything begun below them. It never touches leaves.

**A release** [model] empties a key's slot for good, by an admin order that names its `s_in`. This board's copy of the key is gone. The same commit brings the last floors in its tombstone up to date, and the tombstone stays.

**Leaving for another signer** isn't possible: no key leaves the boards except to another board.

### 10.2 A dead board: Recover

**Recover wakes the sleeping copy on the partner board,** and nothing else. The admin's order names the key, the board's own signed request, and `C_max` (7.1). In one commit the copy becomes active, starts at the bottom of its **own, never used** leaf range (5.3), and gets vote marks of `C_max + 1`. It still has no ceiling, so it signs nothing. Once the board has shown these marks, the tool makes it the holder and extends its ceiling.

**The silence.** Duties resume after `C_max`: **about 60 to 90 days** with a 90-day ceiling renewed monthly. It can't be shortened, because a hostile host could have had the old board sign that far ahead and kept the signatures.

**It is safe even if the old board is alive.** The two share no leaf, and their votes lie on different sides of `C_max`. Nothing rests on the operator's word that the board is dead.

**What a dead board costs:** the silence for its active keys; and for the partner's keys their second copy. Until registrations close, registering a new key is faster than waiting. A key with no copy left needs an exit, requested from the withdrawal address, and a new validator, which after the switch may need a proof this design doesn't give (5.4).

### 10.3 The pair

Two boards, each active for 10 keys and holding the other's 10 asleep. When one dies, the other ends up signing for 20, and its flash then wears twice as fast. This version can't make a new sleeping copy from a running board. An operator who wants a spare puts a second copy on a third board when the key is made.

Keep the two boards on separate power, better in different places. Once a year, ask each board for a signed request for every key, which proves that the copies still open, and measure the cell.

### 10.4 What only the operator and the offline tool can guarantee [paper]

Two boards can't see each other. If the tool gave two copies overlapping ranges, one leaf could be used twice, and then others might forge that key's signatures. If it treated two stays as holders, two boards could cast conflicting votes, which is slashable.

So the tool keeps an append-only **register** of ranges, orders, ceilings and holders, and backs it up before any order leaves it. It also prints a numbered **sheet** with the fork schedule and the highest ceiling ever signed, kept apart from the backup.

| Lost | What happens |
|---|---|
| the register; its newest backup is there | nothing |
| the register and the newest backup | the tool starts from the sheet. Every board is unplugged once. Keys are silent for up to about 90 days |
| the sheet too | a key goes on only if every board that holds a copy answers, one shows it active and all others asleep. Any other key has to exit |

---

## 11. Speed

**Measured on the real board on 29 December 2026** at 160 MHz, with a test key of 2^23 leaves and the search on an Apple M5 Pro laptop: one signature 42 ms (median of 64 in a row, 38 to 71 ms), 35 ms of it on the board; the first after a restart 57 ms once the board is up. [Details and how to repeat it](../leanxmss-bench/). That firmware writes its records to flash but doesn't read them after a restart. It had no rules, no sealed key and no hardware counter.

**Estimated for the finished firmware:** about 50 ms for an attestation, 0.35 s when the log changes its segment, 0.25 to 0.55 s for a block. Unsealing, the counter, parsing and the rules will add time that we haven't measured.

One board signs one message after another. If the host loses a key's public tree, the board can rebuild 1 024 leaves of it at a time by an admin order, about 21 s each. [paper]

---

## 12. Later: a cluster [paper]

Not part of SOLO, and we promise no date. Several boards on different hosts will have to agree before one of them signs, so that a signer can fail without waiting for a person. We are working on four boards of which three must agree. It would use the same kind of board and share the signing core with SOLO, with its own firmware image. SOLO has no voting, no lease and no switch to such a mode.

---

## 13. Open points

**Under review, and may change this text:**
- **Leaves by epoch.** The ERC-8570 draft ties duty leaves to the epoch. Our ranges break its rules, and following it needs full-size keys. This would change 5.1, 5.3, 6.1 and 10.
- **Where the search runs** (7.3). Today the host searches. This depends on the chip (1.1).
- **Requests for blocks in the remote-signing API** (7.6).
- **A proof for new validators after the switch** (5.4).
- **Keys through a new initialisation** after an empty cell (4.2).
- **Import from other tools** (5.5).
- **Where the line for physical access lies** (section 2).
- **The boot stage's log, TrustZone, and a second signature by the operator on updates** (9).
- **Tying the fee recipient into blocks with an outside bid** (7.1), and **making a new sleeping copy from a running board** (10.3); without it, replacing a board after two years leaves its partner's keys without a second copy (6.5).

**To be tested on real boards before anything is locked:** that the counter and the four registers keep their values on the cell and through a change of cell; that only our firmware can step the counter; writing past a cut word; an interrupted erase; how long a wipe takes; the crystal's accuracy; the whole lock order up to its last step; power cuts at every point of a commit.

**Not settled either:** the signature schemes (5.1, 9), the length of the ceiling and with it of the silence (7.1, 10.2), and who keeps the release keys.

**Before we recommend mainnet:** three months of continuous duties on a test network, a peer audit of the code that decides what may be signed, and an outside cryptographer's review of the host search (7.3).

**No claim of conformance with NIST SP 800-208.** It forbids exporting private keys even encrypted, and our import, sleeping copy and handover do that.

**If Ethereum chose PQ Gasper instead of PQ Orbit,** leaves would follow from the message, two copies would share them, and whether a sleeping copy can be woken safely is open. We would support it all the same; only an outline exists.
