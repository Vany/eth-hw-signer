[eth-hw-signer](../README.md) › Specification

# eth-hw-signer: specification of the leanXMSS signer

*2 January 2027.* This page says how to build the signer we call **SOLO**: one small board signs for a key, and only while two servers of the operator let it.

**This is a new design, and no firmware follows it yet.** The [test firmware](../solo-fw/) still follows the older one, with a sleeping copy on a second board; that text is [this page as of 1 January 2027](https://github.com/Vany/eth-hw-signer/blob/033faa5410e82bb1f12a6ba21d90cbce14ad309b/docs/specification.md), and [known gaps](../solo-fw/KNOWN-GAPS.md) lists the differences. The BLS specification before both is under the tag [`bls-design`](https://github.com/Vany/eth-hw-signer/tree/bls-design).

**No outside person has reviewed any of this.** Each part carries one of these marks:

| Mark | Meaning |
|---|---|
| **[board]** | ran on the real board, in the [measuring firmware](../leanxmss-bench/) |
| **[board, test]** | written in the test firmware and done on one real board on 1 and 2 January 2027, with test keys: the [first run](../solo-fw/FIRST-RUN.md), and after it signing for a patched Teku on a local network (7.6) |
| **[model]** | written in the test firmware and tested on a software model of the board. Source: [`solo-fw/`](../solo-fw/) |
| **[search]** | no code. A program went through every order of events in a small model of the procedure, with a few epochs, slots and leaves, and looked for a leaf used twice or a slashable pair; for the log in flash (4.2, 6.5, 6.6), for older marks accepted, a sound board stopped, or a board with no way out. It found none with the rules as written here, except where the text says so, and did find one when one of the main rules was taken out. These models aren't published yet |
| **[paper]** | designed, not written |

Where a part has no mark, it is [paper]. **Under review** means that the text may still change there; section 13 lists those points.

| Part | Section | Status |
|---|---|---|
| leanXMSS signature with the search on the host | 7.3 | [board] with a test key; [board, test] with a record and rules |
| Message parsing, domains, signing root | 7.1 | [board, test]; the full set of cases [model] |
| Duty rules | 7.1 | votes, blocks and envelopes [board, test]; the rest [model]. The payload-timeliness rule by epoch and the floor for a new board are new: [search] |
| VRF reveal, state root of a block | 8 | [board, test]. On the local network the executable specs computed the same state roots for the blocks of the two runs where we checked |
| Leaves by epoch | 6.1 | [search]. The test firmware counts leaves up instead |
| Record and order of writing | 6.2, 6.3 | the order of the two commits, and the loss of the newest record [search]; the manifest and the rules for damage are [model] in an older form with one more commit |
| Flash log, rollback counter | 6.5, 6.6 | [board, test] for signing, a restart by software, a lost counter after unplugging without a cell, and the wipe after it; a power cut during a write and a full log [model]; the two sets of registers, the start without them and the reset of the backup area [search] |
| Rate cap | 6.4 | [model] |
| Proof of possession | 5.3 | the signature [model]; its place in the ceremony [paper] |
| Oracle, vault, the limit | 9 | the limit and the loss of keys [search]; the encrypted sessions [paper] |
| Ceremony, sealed secrets, package | 5 | [paper]; the test firmware uses a stand-in that protects nothing |
| Where a key starts on another board | 10.1, 10.2 | [search]; the host's change from one signer to the next ran on two software models, without an oracle |
| Defences against faults | 7.4 | the repeated computation and the check before release [model]; the rest [paper] |
| The signer in software | 10.4 | [paper]; its wait after a start [search]. The same code has signed in our tests, as the software model of the board |
| The stream | 7.6 | [paper]; the test firmware has an older form |
| Permanent lock, boot stage | 4.3, 9.6 | [paper] |
| Coin cell and its replacement | 4.2 | [paper] |
| Importing a key made by pqkeygen | 5.4 | through the offline machine and the safe [paper]; trial keys, short and of full size, opened on the host [board, test] |
| Cluster | 12 | [paper], later |

**Words used.** A **leaf** is one of the one-time keys inside a leanXMSS key. A **duty** is a message a validator signs: a vote, a block and so on. An **epoch** is 32 slots, 6.4 minutes on mainnet. **Izar** is the planned fork that brings leanXMSS; "the switch" means the same. **PQ Orbit** (EIP-8558) is the consensus design it uses. The **VRF** makes the random value a proposer puts into its block, the **reveal**. **`M`** is the 40-byte message that gets signed: the 32-byte signing root and 8 zero bytes. **`R`** is the randomizer of a signature and **`c`** the count that leads to it (7.3). A key's **marks** are the highest slots, epochs and leaves it has signed. To **burn** a leaf is to mark it used without a signature. **Flash** is the chip's permanent memory. The **host** is the computer the board is plugged into. The **operator** owns the keys. The **offline machine** is the operator's computer that never touches a network. The **safe** is where the operator keeps the keys offline. The **oracle** tells a board the epoch, the **vault** gives it its keys (section 9). A board's **package** is its validator keys, encrypted for that board alone. A **link key** is a secret that one board shares with one server. **pqkeygen** is another tool that makes leanXMSS keys. The **ceremony** sets up a board at the offline machine (5.2).

**What changed after our application.** The [proposal on the Lido forum](https://research.lido.fi/t/12354) describes the older design. Since then the sleeping copy, the 90-day ceiling, the separate leaf ranges, moving a key between boards and updating a board in service are gone. An oracle, a vault and the operator's safe came in. Section 10.6 says what got better and what got worse.

---

## 1. The product

**Open firmware for a small board that you buy yourself.** We publish links to hardware that fits, signed releases and a guide. You buy the board and the coin cell, flash the firmware and lock the chip for good. We don't make, sell or ship hardware. None of the releases, the lock or the guide exist yet, so for now a board is for test keys only.

**For whom:** operators with tens or a few hundred validators on their own machines. A board is meant for 10 keys and takes at most 20.

### 1.1 Parts

The prototype is built for this hardware. **The design isn't tied to one chip:** if the requirements change, or a more suitable chip turns up, we change it. We plan to test one that may be able to do the search of 7.3 itself. Section 4 keeps apart what the design needs and what this chip gives.

| Part | The prototype's | Note |
|---|---|---|
| Board | WeAct STM32U585CIU6 core board, 2 MB flash, 25 MHz crystal | stock. One per 10 validators, and a spare |
| Coin cell | 3 V lithium, CR2032 | keeps the rollback counter alive without USB power (4.2) |
| Cell holder | any CR2032 holder with two wires | goes to the header pins `VB` and `GND`. The board has no holder of its own |
| Cable | USB-C, data | |
| Oracle | a small server in a different infrastructure from the host | 9.1 |
| Vault | a server that holds encrypted packages | 9.1 |
| Offline machine and safe | a computer that never goes online, and offline storage for the keys | 5.2 |

One board with its cell and holder costs about $14. Check what arrives: the chip's marking, and a crystal of 25 MHz. Firmware built for another crystal runs the chip at the wrong speed.

Whichever chip it is, the product must work on a ready-made board that anyone can buy.

### 1.2 From parts to a working board

1. Buy the boards, cells and holders. **Buy one board more than you need:** the spare is how you change a board without a gap (10.1).
2. On the offline machine run our installer. It checks the release's signature, erases and writes the chip, reads everything back, and only then locks it (4.3). Until the lock, whoever controls that computer controls the board.
3. Fit the cell.
4. Make the validator keys, or import them (5.1, 5.4). They go into the safe.
5. Hold the ceremony (5.2). The board gets its settings, and the files for the oracle, the vault and the host come out.
6. Plug the board into its host. It opens its two sessions and gets its keys. See that it is healthy, then release it at every oracle machine (9.1); only then does it get the epoch.
7. Check each registration on the chain against the offline data (5.3).

A board can't prove from a distance that it is genuine: there is no manufacturer's certificate behind it. That is why it is set up at a computer you trust.

### 1.3 What we don't build

An enclave on a large processor, a hosted service, or a BLS signer. There is no threshold signing in SOLO, no aggregation and no sync-committee messages. No signer takes over from another by itself.

### 1.4 What it follows

- **leanXMSS:** [lean-xmss](https://github.com/leanEthereum/lean-xmss) `1ae5698`, with `formal/Scheme/Spec.lean` as the normative text: trees of height 32, 80 chains of 4 values (digits 0 to 3), digit sum 160, 20-byte values, 40-byte messages, 2 264-byte signatures.
- **Consensus:** consensus-specs `specs/izar` at `b756863`, PQ Orbit ([EIP-8558](https://eips.ethereum.org/EIPS/eip-8558)). We compared it with v1.7.5: every message the test firmware signs is unchanged, and the state-root rule of section 8 gives the right result on the 1 015 distinct blocks we took from that release's minimal-preset tests. That check was of the rule, not of the firmware.
- **Keys and registration:** [EIP-8483](https://eips.ethereum.org/EIPS/eip-8483) at `0c6b1c1a`.
- **Leaves:** the draft [ERC-8570](https://github.com/ethereum/ERCs/pull/2401) at `d262ac59`, for duties and for registrations. It changed several times in December. If its table of leaves changes, we need a new firmware version, and that one takes new keys only (6.1).

---

## 2. Threat model

**What is protected:** the signing seed `S`, the randomizer secret `prf` and the VRF seed `V`; each leaf's single use; and the validator's safety, meaning no slashable signature and no registration or exit the operator didn't order.

| Attacker | Can | Can't |
|---|---|---|
| **Root on the host.** The main case | send, drop, repeat, reorder and delay anything, also what goes between the board and its servers; choose every message; lie about the time; cut the board's power; keep everything it ever saw | write the board's record or roll it back; read what passes between the board and its servers; read a secret; run code on the board; speed up its clock |
| **The vault,** alone or with the host | give or refuse a board its package | open a package: only that board can. Extend how long a board signs |
| **The oracle,** alone, or someone who copied its link keys | name a wrong epoch, ignore an order to stop, go silent | ask an honest host for a false duty; give a board its keys |
| **Someone on the wire** between an honest host and the board | what a hacked host can do to the signer; show the host a false status, which silences the key | more than a hacked host. With an honest oracle nothing that protects a key rests on the wire; against a hacked one the host's own checks (9.4, 10.1) need an honest wire |
| **Someone with the board in hand** | all the host can; glitch the supply and the clock; measure power and radiation | read or reflash a locked chip. We add defences (7.4) and claim no immunity |

What follows from it:
- **The board's own record is the only guard.** The chain accepts a signature at any leaf, so nobody else would notice a second use.
- **Permission ends by itself.** An order to stop travels through the host, and a hostile host would drop it. But the board signs only a limited time past the last epoch the oracle named (9.3), so holding messages back gains the host nothing.
- **The host can always deny service.** It can stop or delay signing, block a key for about as long as the limit by having it sign ahead, waste leaves and wear within the caps, and choose what a vote says within the slashing rules. The board has no view of the chain.

**Two cases we don't cover:**
- **The oracle hacked, and also the host or its wire,** even one long after the other. Then a board the operator has given up can go on signing beside its replacement: conflicting votes, which are slashable, and the same leaf for two messages, which can let others forge that key's signatures. The same holds while a board is being changed as planned (10.1). Copied link keys of the oracle count as the oracle.
- **The operator's own mistake.** If one key is set up on two boards that both run, neither sees the other, with the same two results (10.5). The ceremony and the guide warn of it in plain words. Nothing in the firmware catches it.

**Smaller ways to a leaf used twice** stand where they belong: a lost journal and a second, different registration (5.3); clocks wrong by an epoch or more (10.2); a copy of the file of the signer in software, started beside it, or its memory restored (10.4).

**Outside the model too:** a compromised offline machine or safe; a stolen release key; a laboratory that opens the chip; a break of Keccak, AES-256 or leanXMSS. Whether a person who can touch the board without laboratory tools (take out the cell, for example) belongs inside is **under review**. In today's design taking out the cell only stops the board.

With the signer in software, less of this holds: 10.4.

---

## 3. Invariants

Every rule below serves one of these.

- **I1. One message per leaf.** For each key, the one-time values of a leaf are opened at most once, for one message and one codeword, by all boards together. One board keeps this by its record (section 6). Two boards keep it by never signing in the same epoch, and that rests on the operator following section 10.
- **I2. Record first.** Before any one-time value is computed for a signature, the board's own flash says that the leaf is used and names the message. Nothing outside the board can write or lower that record. (For a signer in software its memory stands in for the flash: 10.4.)
  - One check computes a whole one-time key with no message and so without a record: the check of the package in the ceremony (5.2), always at leaf 32 766, which nothing signs with. Only public values come out of it.
- **I3. Marks only rise.** A board starts a key only at an epoch in which no other board can have signed.
- **I4. Safe duties only.** The board computes the signing root from the parsed message. It refuses slashable messages, other networks, exits, and registrations outside the ceremony.
- **I5. Secrets are open as briefly as possible.** `S`, `prf` and `V` exist in the clear on the board only inside one operation, and are then wiped. A one-time value leaves only as part of a signature the board has verified.
- **I6. Permission ends by itself.** A board signs only up to the last epoch the oracle named plus the operator's limit.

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
| Only firmware signed by us runs, and never an older version | open, see 9.6 |
| A rollback counter outside the flash. It keeps its value without USB power, only our firmware can step it, and nothing can set it or step it back. If it is ever reset, it must land below 2 | the 32-bit monotonic counter `TAMP_COUNT1R`. Only upward, one step per write. It lives on the coin cell when USB power is off |
| A crystal clock the host can't speed up, at most 100 ppm off | the 25 MHz crystal, whose rating we haven't read yet. It measures uptime, not the time of day. If it stops, the board signs nothing |
| A random source | the chip's generator. In the ceremony the offline machine's randomness is mixed in |

### 4.2 The coin cell

The counter resets to 0 when USB power and the cell are both gone. A board can't tell that from somebody putting back old flash contents, so it stops.

**The rule: a board whose cell ran out while the power was off is set up anew.** You replace the cell, wipe the board and hold another ceremony with the keys from the safe. Its keys are silent as after a dead board (10.2). There is no reduced mode without the cell.

**Planned replacement, before the cell is empty.** By the manual and the board's schematic, the counter runs from USB power while that is on, so changing the cell under power keeps the counter.
1. Measure the cell at the `VB` pin, with USB power on.
2. At 2.7 V or more, move the cable from the host to a plain USB charger, so that a hostile host can't cut the power halfway. Moving the cable relies on the old cell. Below 2.7 V leave the cable where it is. A power cut while the cell is out means a new ceremony.
3. Change the cell. With the old cell out, the pins `VB` and `GND` should read near zero (by the schematic; not tried). Measure again there with the new one in, not on the cell: that also shows a bad contact.
4. Leave the board without USB power as long as in step 8 of the ceremony (5.2), restore it, and check in the report the oracle receives that the board came up sound. The host could lie about it.

**The board can't warn you.** On this board the chip sees the supply behind a diode, not the cell. So measure once a year. By our estimate, not tested, a fresh cell outlasts the board's two years of service (6.5); replace it early if it measures below 2.7 V.

**A chip erratum.** ST's ES0499 (2.2.9, 2.2.10) says that a supply that sags to between 0.1 and 0.7 V and comes back may skip the reset and leave unpredictable values in the counter and the registers beside it. The finished firmware has to turn on the chip's monitor for that supply (`MONEN`) and keep those registers in two sets, each with its own checksum, both written at every change (6.5). It resets the whole area only when the admin has ordered a wipe of a frozen board, and neither set can be believed or the counter is more than 2^25 above anything in the records (by our count more than a board reaches in its life); and always when a board with nobody to ask is set up (6.6). **Never on a board that came up sound:** a power cut right after the reset would stop it. And not merely because the counter is above the record: old flash put back looks the same [search]. The test firmware does none of this yet.

### 4.3 Locking

A board that will hold a mainnet key gets its keys only after it is locked. The order:
1. erase the whole flash;
2. reset the backup area, so the counter reads 0;
3. write the release and set the option bytes: boot address, no bank swap, write protection, no unlock key. Whether TrustZone is turned on, which can only happen here, is open;
4. read back the flash and every option byte, and compare them with the release;
5. set readout protection level 2. **This can't be undone by anyone;**
6. fit the cell;
7. hold the ceremony, which includes a test without power (5.2).

Steps 1 and 2 matter because raising the level erases nothing: old records or an old count would stop the locked board until an extra wipe or reset. Everything up to step 4 is rehearsed on a board that stays unlocked.

**If the supply sags during the locking, or the first ceremony is cut short,** the board isn't lost: with neither readable settings nor the record of a wipe it can be set up, and the ceremony begins by resetting the backup area and erasing the whole log. If its settings were already readable, the admin wipes it first [search].

**Unlocked boards are for test networks.** The firmware records the level at which it was set up. A board running at another level than its record says freezes. An unlocked board refuses keys whose network is mainnet, and so does the offline tool.

---

## 5. Keys and the ceremony

### 5.1 What lies where

| Who | Keeps | Loses at every start |
|---|---|---|
| **Board** | settings, and the marks of each key | the package from the vault, still encrypted; the limit; both sessions |
| **Host** | nothing secret: the public trees | |
| **Vault** | for each board: the encrypted package, a link key, whether the board is stopped | |
| **Oracle** | for each board: another link key, its limit `N`, whether it is released, whether it is stopped, its last epoch if one is set, the highest epoch it ever gave it | when the board answered and what |
| **Safe** | **the keys in the clear** | |
| **Offline machine** | the admin key, the settings file, the journal (10.3) | |

**Each key has** a seed `S` (32 random bytes), from which the public key (40 bytes: `P` and the tree's root) and `prf` follow; a VRF seed `V`, independent of `S`, and its public root. Every key is full size: 2^32 leaves.

**The keys lie in the operator's safe, and guarding it is the operator's job.** Whoever copies the safe can sign as the operator, and no board can prevent or see that. Losing a board costs time. Losing the safe means that the keys can't go onto another board.

**The board's settings,** fixed at the ceremony and unchanged until the next one:
- the board's id, the admin's public key, the lock level;
- three secrets, sealed with the chip's own key: the two link keys, and `W`, the key that opens the board's package;
- the network: `genesis_validators_root` and chain id. Only for a local test network also two version numbers (7.1), slot length and slots per epoch; for public networks these are built in;
- **the limit `N`:** how many epochs the board signs past the last epoch the oracle named. The operator chooses a time, and the tool rounds it down: one hour gives `N` = 9 on mainnet;
- for each key: its public key and VRF root, its fee recipient, and its first epoch `s` on this board (section 10), at least 1.

Another key, another fee recipient or another limit needs a new ceremony for that board.

**No fork dates.** The firmware has two message formats built in, the current one and the next (7.1). The board doesn't know when a fork comes.

### 5.2 The ceremony

The board is plugged straight into the offline machine. We take that cable as safe, so the board needs no public-key encryption: the two sides agree on plain 32-byte secrets, which hold against a quantum computer too. This is true only if the machine is offline and clean.

1. **Settings.** The tool reads them from a file or asks, and shows them all. The operator checks the machine's clock against two sources.
2. **The warning.** Before any key goes on a board the tool prints:
   > **Stop the old board first, and wait until `<time>`. If two boards run with one key, you lose money and the key is spoiled for good. No board will notice it for you.**

   For a planned change (10.1) it prints the other order instead: see that the new board is healthy, then enter the old board's last epoch at every oracle machine, and only then release the new one.

   The tool works out each key's first epoch `s` and that time from what the operator tells it (section 10), and writes it into the journal.
3. **Secrets.** Board and tool each give 32 random bytes. `W`, both link keys and the board's id are derived from both, so one weak random source doesn't spoil them.
4. **The settings go to the board,** signed by the admin key together with the board's random bytes of step 3, so that older settings can't be played back. The board refuses the whole set if something in it isn't allowed: a key that isn't full size, one key twice, a mainnet key on an unlocked board.
5. **One commit** writes the settings and the first record of every key. The tool reads everything back and compares.
6. **The package.** The tool encrypts `S`, `prf` and `V` of every key under `W`, each as its own AES-256-GCM ciphertext that names the board, the key's place and the secret. The board opens every secret once, checks it against the public key and the VRF root, and wipes it.
7. **Registrations,** if any are due (5.3).
8. **A test without power.** The board must come back sound. This shows that the cell holds the counter, but only if the test lasts longer than a board keeps its counter without a cell. We haven't measured that time: our one board had lost it after 15 minutes, and a minute is too short to tell. Until it is measured, take at least 15 minutes.
9. **Out of the machine** go the package and one link key for the vault, the other link key for the oracle, and the public trees for the host. Then the tool deletes its copies of those secrets. That is a claim about our tool; no board can check it.

**If the ceremony is cut short:** before step 5, start again. After it, or if the board comes up frozen, wipe it first.

**Keys are made on the offline machine.** On the chip itself it would take far too long. We haven't measured how long our tool needs for a full-size key.

### 5.3 Registration

**The proof of possession** of EIP-8483:
`keccak256(domain ‖ chain_id ‖ bls_pubkey ‖ xmss_pubkey) ‖ 8 zero bytes`, where the domain is `keccak256("leanXMSS validator registration proof of possession v1")`.
- **The board signs it, and only during the ceremony.** The commit of step 5 opens this permission, and the next restart ends it.
- It does the search for this one signature itself: 7.4 s on average, 34 s or more in the slowest 1 %.
- The leaf comes from ERC-8570's rule for such signatures, from leaves `0` to `31 743`, which no duty uses. The tool writes it into the journal as spent before the board opens it. A lost try spends its leaf.
- If the journal is lost, the same registration gives the same signature again, which is harmless. A different one could meet a spent leaf, with a chance of about 1 in 31 744 for each leaf spent before.

**The proof doesn't cover the VRF root or the sweep threshold.** A wrong root in the registration would mean that the validator can never propose, and after registrations close nothing repairs it. So the request is built from the offline machine's data, never from the host's, and the operator compares the registration on chain with the offline copy, field by field, through a node that isn't the signer's host. A registration must be processed and final before registrations close, which is planned to happen ahead of the switch to leanXMSS.

**New validators after the switch: under review.** Current drafts (EIP-8394) ask a new validator to sign one more proof with its leanXMSS key. This design doesn't give it yet.

### 5.4 Importing a key made by pqkeygen

A key made by pqkeygen comes as an ERC-8519 keystore with its EIP-8559 record of used leaves. The offline machine opens it, never the host. It checks both trees against the public key and the VRF root and puts the key into the safe; from there it is a key like any other.
- **Its registration** is signed by pqkeygen or in the ceremony. Its leaves are in the EIP-8559 file or in the journal, and the tool skips both.
- **A key that has already signed duties elsewhere: under review.** The other signer would have to be stopped for good first. Its record isn't authenticated: if the old signer was made to sign ahead and the record doesn't show it, our board could sign a conflicting vote or use a leaf again.
- **Copies exist outside the safe,** in the keystore and the mnemonic.
- **What has run so far is less than this.** On 1 January 2027 our test program put short trial keys of pqkeygen (2^21 leaves) on a real board, and a patched Teku voted and proposed with eight of them: [what ran](../solo-fw/FIRST-RUN.md). The keys were opened on the host, not on an offline machine. On 2 January a trial key of full size, 2^32 leaves, signed a vote, a made-up block and its envelope on the same board, without Teku. Its leaves were counted up from 2^20, not taken by epoch, and the host made only a part of its trees: 2^22 leaves and 2^23 slots, about three years.

---

## 6. Leaves and the record

### 6.1 Which leaf

**The leaf follows from the epoch,** as the ERC-8570 draft asks. Every epoch `g` has 16 leaves, from `base = 2^15 + 16 · g`. A full key has enough of them for about 268 million epochs.

| Leaf | For | What keeps it from being used twice |
|---|---|---|
| `base` | the vote whose target is epoch `g` | the target must lie above the last one |
| `base + 1` | the payload-timeliness vote in epoch `g` | its epoch must lie above the last one |
| `base + 2` to `base + 15` | blocks, payload envelopes, proposer preferences | `next_leaf`, which only rises |

- For the last kind the board takes the higher of `next_leaf` and `base + 2`, and refuses if that is past `base + 15`.
- The host never names a leaf. For proposer preferences it names the epoch in which they are signed, because the message doesn't hold it. The board takes only the epoch of the proposal or the one before.
- From epoch `2^28 − 2^11` on every duty is refused: the key has no leaves for it, and the numbers would wrap around onto used ones.
- **A key keeps this one table for life.** Under another one separate epochs would no longer mean separate leaves. So a release with another table takes new keys only.
- Once a leaf of the last kind was used in a later epoch, those of earlier epochs are closed.
- **Why this way:** a board that takes over a key knows its leaves without any record from the old one. The price: two boards that sign by mistake in one epoch use the same leaf (10.5).

### 6.2 What the board stores

**Per key,** about 300 bytes by our estimate:

| Field | Rule |
|---|---|
| the vote's last source and target; the last payload-timeliness epoch; `next_leaf`; the last slot of a block and of proposer preferences; the first epoch `s` | only rise |
| last signed `M` of a block and of an envelope | written in the first commit, before the signature. A new block empties the envelope's |
| the entry in flight: leaf, `M`, state | `open` → `committed`, with `R0` and `c`. Never back |
| rate allowance, anomaly count, state (active or frozen), format version, CRC | |

**Per board:** the settings of 5.1. **No validator key is in the flash.**

**The manifest.** Every write is one or more records and then a manifest that lists the address and number of every current record. A record counts only if the newest verified manifest names its address. Nothing found by scanning is ever used to sign.

**Damage is never read as "empty",** except when the registers are lost and there is nobody to ask (6.6, start, step 1). An unreadable word in one key's record stops that key until a new ceremony. One in the settings or in the manifest freezes the board. Anything written after the newest manifest is an unfinished write and is skipped.

### 6.3 Order of writing

1. Check the request against the record, the duty rules, the limit, the rate cap, and the path of the leaf to the key's root. A refusal changes nothing.
2. **Commit** the record: the marks move, the leaf is taken, the allowance is charged, the entry names leaf and message. The write routine compares the new record with the stored one before it writes, and again with what it reads back: the leaf must be the one that 6.1 gives, and no mark may fall.
3. Open `prf` only. Compute `R0 = first 20 bytes of Keccak-256(prf ‖ P ‖ frame ‖ M ‖ leaf)`, where `frame` is the constant that `Spec.lean` puts there. Do it twice, on separate code paths. Compare. Wipe `prf`. Give `R0` to the host.
4. When the host brings `c` (7.3): **commit** `R0` and `c`.
5. Only then may anything for this signature touch `S`.

**After a restart an unfinished entry is burnt,** never continued. Going on would open a leaf twice if the newest record was lost [search]. Both commits are needed: with one, a lost record would take the marks with it [search].

A key has one entry in flight. A new request that passes all checks burns an open one.

### 6.4 The rate cap

Each key may use **3 leaves per epoch, with a burst of 35.** The allowance refills by the board's own crystal, is stored with every commit, and gains nothing from a restart or from time spent without power. A key can't run out of leaves any more, so the cap now only limits how fast a hostile host can wear the flash. A key that spent its allowance just before a restart waits up to 128 s. Both numbers are fixed for the product.

### 6.5 The log in flash

- **Region:** 512 KB in four segments of 128 KB, on the chip's most durable pages. Three rotate, and one stays erased for a wipe.
- **A write is not trusted until it is read back.** By the manual, a word caught by a power cut may read as blank, valid or damaged, and may change later. So the flash alone never says where the log ends. Four registers that live on the coin cell do:

| Register | Holds |
|---|---|
| `NEXT` | the first word that no write was ever started on. It moves before a write begins, so a word a power cut may have touched is never written again |
| `LAST` | the newest manifest that was written and read back. Only when it is set does a commit exist |
| `SEG` | each segment: erased, used, or must be erased |
| `CUTS` | how many writes were cut |

A fifth, `SESS`, counts the sessions of section 9.

**The registers stand in two sets,** each with a checksum and a number. Every change goes into one set, is read back, then into the other, before the next step begins. A start takes the set that verifies, the one with the higher number if both do, and makes them equal first. If neither verifies, or both are all zero, the registers are lost, and `LAST` counts as 0. With one set a power cut can stop a sound board; with two written in turn a sagging supply can take the board back one step [search]. The test firmware has one set without a checksum.

- **When a segment is full,** the current records are copied to the next one and read back, a new manifest is committed, and only then is the old segment erased. We estimate 0.3 s. If cuts fill the next segment before that, it is erased and used again; the copy never moves on to another one. It opens a new segment only when every segment but the current one is erased or has its erase begun, and another erased one is left for a wipe [search].
- **Waiting after cut writes.** A start that finds `n` cut writes accepts no new write for `2^n` seconds, at most 600. Ten minutes of uptime clear the count. An honest site waits 2 s after a cut that hit a write. Without this rule a host that cuts the power every second would wear the flash out in about a year.
- **Erases that could repeat** wait for ten minutes of uptime and a pause in requests, at most one per segment and start.

**Life of the flash.** For the test firmware's record we estimated 4.5 years with 10 keys at the full rate cap and 2.2 years with 20. The new record is written twice per signature instead of three times and is smaller, so it should last longer; we give no figure until its layout is final. A hostile host that only cuts the power needs about 1.9 years, and about one if it also has every key sign at the cap. The oracle sees such restarts from the first day.

**A board's service life is two years.** Then its keys go to another board with a new cell (10.1).

### 6.6 The rollback counter

`live` is the value of the hardware counter. Every commit's records carry `A_rec = live + 1`. After the record and its manifest are written and read back, and `LAST` names the manifest, the counter goes up by one. Only then does anything leave the board or touch `S`. The offset `O` is 2, so a working board's counter never equals a reset one.

**At every start, and before every commit, in this order.** `R` is the record of the manifest `LAST` names.
1. `LAST` is 0: write and erase nothing in the flash, because what a scan finds now may be half written and read well only this once. If a settings record or the complete record of a wipe can be read, freeze; the admin orders a wipe, also of a board that was already wiped. If neither can, there is nobody to ask: the board waits for a ceremony like a fresh one, whatever its counter says [search].
2. `R` is the record of a wipe and `live ≤ A_rec`: finish the wipe, then wait for a ceremony.
3. `LAST` names something unreadable, or `live < 2`: freeze.
4. Compare `R`'s `A_rec`. `A_rec = live`: go on. `A_rec = live + 1`: the power went between the record and the counter; raise the counter and go on. `A_rec < live`: older flash was put back; freeze. `A_rec > live + 1`: the counter was lost; freeze.
5. Every address in the manifest must hold the record it names, and the lock level must be the recorded one. Otherwise freeze the board. A damaged record of one key stops only that key (6.2).
6. Accept.

**A frozen board signs nothing and commits nothing.** The way out is a **wipe**, ordered with the admin key at the offline machine, over a random number the board has just given out. The order is checked with the admin key in the newest readable settings, or, if there are none, with the one named in the newest complete record of a wipe:
1. choose a counter value above everything the store shows, including what its unreadable words may hide (if 4.2 asks for a reset, it comes before this);
2. write one record with the next admin key and that value into a free segment and read it back (which one, below); then set `LAST`. If the board was sound and a key's record readable, it also holds the highest epoch that key has touched. After a loss of the registers such epochs aren't used;
3. raise the counter to that value;
4. erase everything else, the sealed secrets included.

**Which segment:** if the registers could be believed when the order came, one that an earlier erase or wipe had begun, before any other, except the one `LAST` names and, while `LAST` names a record, the one that holds the record that checked the order. Otherwise an erased one. If none was known to be erased then, one that holds neither what `LAST` named when the order came, nor the newest manifest, nor the record that checked the order; and of those, one without readable settings or record of a wipe, if there is one [search].

A wipe that is cut after step 2 continues at the next start. The next ceremony gives the board new secrets, so nothing sealed or addressed to its former self works any more.

**The ceremony on a board with nobody to ask** scans once more, and stops if it now finds settings or the record of a wipe. Then it resets the backup area and erases all four segments, also those that read blank, before it writes.

**If a wipe can't be verified,** a locked board is scrap. That now means only: `LAST` still names a record, and the flash is so damaged that neither settings nor the record of a wipe can be read.

**Two limits we accept.** A board that has lost its registers and also has damaged settings takes a ceremony from anybody, a hostile host too. It can also get there with sound flash, if cuts have left several segments half erased and the registers are lost a second time during the wipe [search]. It holds no key then and gets none of the operator's. What is lost is a board that needed a new ceremony anyway. And older flash that happens to match both the counter and `LAST` is accepted, also an old record of a wipe with its epochs [search]. We know no way to put flash back into a locked board.

---

## 7. Signing

### 7.1 What the board signs, and the rules

The host sends the message's fields and names the key. The board checks the type against a fixed table, takes the domain from its own network, and computes `M`. It never signs a hash from the host.

| Duty | Rule, beside the limit and the rate cap |
|---|---|
| Attestation | source not above target; target strictly above the last one; source not below the last one |
| Block | slot strictly above the last block's |
| Proposer preferences | slot strictly above the last ones'; the fee recipient is the one in the settings |
| Payload-timeliness vote | **epoch** of its slot strictly above the last one's |
| Payload envelope of a self-built block | below |
| Proof of possession | only in the ceremony (5.3) |

- **Epoch floor:** a block, an envelope, preferences or a payload-timeliness vote is refused in an epoch below the last vote's source, or below the key's first epoch `s` on this board. An honest duty never is.
- **The same message again:** a block or an envelope may be signed again at a new leaf. A vote, a payload-timeliness vote and preferences may not (7.5).
- **Everything else is refused:** builder bids, builder registrations, aggregates, sync messages, exits. In the current Izar specification exits are requested from the withdrawal address.

**Two formats, no fork date.** The firmware knows two versions of the messages, the current one and the next. The request names one of them, and that number picks both the format and the version in the signature's domain. Any other number is refused.
- Marks and leaves are common to both. So a host that names the wrong version gets a signature the network doesn't count, and never a second vote, block or use of a leaf. What is lost is that duty.
- A postponed fork costs nothing. If a fork's format changes after our release, we release again.
- **We have to release before every fork that follows the two built in.** A locked board takes only firmware we signed. If we stop, its validators go silent at that fork, and the way out is the keys in the safe and another signer.
- **One condition:** both versions must number epochs alike, with the same slots per epoch and slot length. Izar changes neither, as far as we found. A fork that does needs a planned change of boards, or a date after all. That isn't designed.
- Test networks take their two version numbers from the settings.
- The board doesn't know whether the switch to leanXMSS has happened. A host that asks for duties before it only moves the marks ahead, at most to the limit.

**The limit.** A key signs nothing in an epoch above the last one the oracle named plus `N` (9.3).

**Fee recipient.** Each key has one, fixed at the ceremony. Preferences that name another are refused, and with none set all are. In a block the board sees only the hash of the payload bid, so **a hostile host can choose a bid that pays someone else.**

**Payload envelope.** When a proposer builds its own payload, Izar wants a second signature by the same key. The board signs one envelope per block:
- only for the block it signed last, recognised by the block's signing root, which also fixes the version;
- only if the payload's fee recipient is the one in the settings. The host sends that address with its four sibling hashes in the payload's tree, and the board folds them itself;
- the same envelope may be repeated, another one for that block is refused;
- the board writes the builder index, the block's root and its parent's root itself.

The host needs two leaves in the allowance for such a proposal.

### 7.2 The board searches: registrations only

The board tries `c = 0, 1, 2, …` with `R = (R0 + c) mod 2^160` until the 80 digits of `Keccak-256(R ‖ P ‖ root ‖ frame ‖ M ‖ leaf)` add up to 160. Then it opens the one-time values, verifies the result and releases it, as in steps 5 and 6 below. The output must be byte for byte what `Spec.lean` gives for the same key, leaf and message.

### 7.3 The host searches, the board checks: every duty

**BEGIN.** The host sends the message, the leaf's hash and its path. The board runs steps 1 to 3 of 6.3 and returns the leaf, `R0` and `M`. The host needs `M` for the search, and for a block it can't compute `M` itself.

**Search.** The host looks for the smallest `c` whose digits add up to 160. This needs no secret.

**FINISH.** The host sends the leaf, the `M` it used, and `c`.
1. There must be an open entry for this leaf, made since the board last got its keys.
2. The host's `M` must equal the recorded one. If not, a plain refusal: the entry stays open.
3. `c` must be below `2^21`, and the digits from the **recorded** `M`, leaf and `R0` must add up to 160. If not, a plain refusal, which is counted and reported to the oracle. It never freezes the key: otherwise the host could.
4. **Commit** `R0` and `c`. From now on no other `c` is accepted for this leaf.
5. Compute the digits again from the record, compare, open `S`, compute the 80 values, wipe `S`.
6. Compute the digits a third time, from the `R` in the finished signature. Complete all 80 chains by these, and climb to the key's root. Only if that gives the right root does the signature leave.

**What this costs in security.** A hostile host may choose among about 25 valid `c`. By our own estimate that leaves about 153.5 bits at the leaf that suits the attacker best, where the standard signer has 159. That is a loss of about 5.5 bits; counted from the full 160 bits of the hash, the loss is 6.5. The estimate ignores quantum attacks and covers a single key, while an operator has many. The published formal proof covers only signers without this choice. **An outside cryptographer has to review it before we recommend mainnet.** If the review finds it unsafe, we have no fast enough fallback on this chip.

### 7.4 Faults and side channels

These are defences, not guarantees.
- **Anomalies.** Two computations that differ, a secret that doesn't open or doesn't match, or a failed verification counts as an anomaly and costs one unit of allowance. After four the key freezes until a new ceremony. A correct board has none, and nothing the host or the vault sends causes one.
- **The check before release** catches one fault in the digits, the opening or the completion. The signature is also masked with a value that is neutral only if the computed root is the right one.
- **Not caught today:** a fault that changes `M`, a mark or the limit in RAM before the duty rules read it. One such fault could let out a slashable signature. Before the product this needs an answer; we plan to have the rules read these values from flash again and judge twice.
- **Secrets can be exercised often** by repeated requests and restarts: `V` at every BEGIN of a block, also a refused one. `prf` and `S` only after a commit that used up allowance. We make no claim about what a power trace of that gives.

### 7.5 Lost replies and repeated requests

The board recognises a repeat by `M`, never by a request number.

| When | Same message | Another message |
|---|---|---|
| the signature is still in RAM | the same signature again; no leaf, no write | the normal path |
| between BEGIN and FINISH | the same leaf, `R0` and `M` again | if the rules allow it, the open leaf is burnt |
| FINISH repeated | same `c`: the same signature, if still in RAM | another `c`: refused |
| after a restart or a loss of the keys, or once the key has signed something else | a block or envelope: signed again at a **new** leaf of the same epoch. **A vote, a payload-timeliness vote or preferences: refused, the duty is lost** | the normal path |

**A used leaf is never opened again,** not even for the same message. An epoch has only one leaf for its vote, so a vote caught by a power cut in the split second before its signature arrives is missed. A standard signer could repeat it.

### 7.6 The stream between host and signer

**The signer speaks over one stream of bytes.** USB, an RS232 line, ssh or a local socket can carry it; to both ends it is the same. A program on the host offers it to the validator client.

**With an honest oracle, nothing that protects a key rests on this stream.** Its far end is the host, and the host is the attacker we build against. So the board checks every request as if the worst host had sent it, and what the host must not read or change is protected inside the message (9.1). Encrypting the stream would add nothing against the host. Against someone on the wire it would help; we leave that to the carrier, as ssh does, and build nothing on it.
- **Someone who gets onto the wire of an honest host** can do what a hacked host can do to the signer (section 2). He also reads votes and blocks a little before they are public, and can show the host a false status, which by itself only silences the key. Together with a hacked oracle he counts as the hacked host.
- **The ceremony is the exception:** there keys cross in the clear, so it runs only over a cable straight into the offline machine, or inside it.

**The frame:** `version and direction 1 | request number 4 | command or status 1 | length 2 | payload | CRC-32 4`, sizes in bytes, numbers big-endian. It is COBS-encoded, so no zero byte stays inside. One zero byte stands before it and one after it.
- **Lost, changed or extra bytes** spoil the frame they hit. The next one is read correctly, and nothing waits for silence.
- **The top bit of the first byte** tells a request from a reply, so a line that echoes confuses nobody.
- **Every reply repeats its request's number.** The host drops a reply with another one, so a late answer is never taken for a new one. The signer decides nothing by this number.
- **A spoiled frame** gets one short reply, "bad frame", with the number 0, which no request uses, and has no other effect. The host takes it only as a hint. The checksum is against noise, not against an attacker.
- **No answer in time:** the host sends the same bytes again, under the same number. For a BEGIN or FINISH 7.5 says what comes back. Messages of the two servers are not repeated blindly: the host first asks for the state.
- **One request at a time.** The signer never speaks unasked, and it has no text commands.

This form is [paper]. The test firmware has an older one, without checksum and request number: [`wire.rs`](../solo-fw/parts/api/src/wire.rs).

| Group | Requests |
|---|---|
| Signing | BEGIN and FINISH for each duty |
| Reading | state and version; a key's state; the epoch last heard and the limit |
| Carried for the servers | messages of the sessions with oracle and vault, which the host can't read |
| Stopping | forget the keys (9.2). It needs no signature: it does no more than pulling the cable |
| At the offline machine only | the ceremony, a registration, a wipe |

Refusals come in three kinds: **never retry** (a duty rule, a used leaf), **locked** (a frozen board or key, no keys, no word from the oracle), **retry later** (no allowance, a missing path, a wait of 6.5). The host must send BEGIN and FINISH for one key one after the other.

The [remote-signing API](https://github.com/ethereum/remote-signing-api) draft covers only leanXMSS attestations so far. For blocks we use our own extension and will follow what the API adopts. On a local network a patched Teku signed votes and blocks through the test firmware on a real board, and a second, unpatched Teku accepted and finalized them. That network had epochs of 8 slots and used consensus-specs from before v1.7.5. The board didn't lose power there and was restarted only once, by software. One key voted in each slot. No second board, no outside bid and no other client was tried.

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

## 9. Oracle, vault, and when the board may sign

**A board signs duties only while it has both:** its keys from the vault, and a word from the oracle that reaches far enough. The host carries the messages of both. It can delay or drop them, but not read or change them.

### 9.1 The two servers

- **The oracle** tells a board which epoch it is. It is a small server of the operator's own, in a different infrastructure from the host, so that one break-in doesn't give both. It has nothing to do with Lido's oracles. There may be spare machines; each one counts as an oracle and must be told of every stop, every last epoch and every release. All of this it writes to its disk before it confirms. A machine added later gets no link key of a board that is closed or being closed.
- **A new board gets "wait" from the oracle until the operator releases it.** Before a release, **every earlier signer of each of its keys is closed** for the epochs from `s` on, also a board that was prepared and never released: by a last epoch below `s`, by a stop after which the table in 10.2 allows this `s`, or by a wipe that showed a highest epoch below `s`. A wipe that showed none needs the stop as well. Without this rule somebody who was interrupted could release the earlier board later, and two boards would sign in the same epochs [search]. A board whose ceremony ended before its link keys left the offline machine needs no closing, but its id is marked as ended. **Each confirmation is in the journal (10.3) before the new board is released:** else a restored machine could lose a stop for good; this is reasoning.
- **The vault** keeps each board's encrypted package and hands it out when the board asks. It can't open it.
- **Stop:** the operator can stop a board at both. A stop is never lifted: the board comes back by a new ceremony, with new link keys. A server restored from a backup may have forgotten a stop, or a board's last epoch (10.1). So after a restore it answers every board "wait" until the operator has entered every stop and last epoch from the journal again; a last epoch that this machine had confirmed before, by the journal (10.3), is then taken without the check of 10.1 [search]. If the journal doesn't show that this very machine confirmed it, the last epoch is entered with the check of 10.1. Only if the machine refuses it does the next point apply, with its "wait" in place of being off: count from the moment the "wait" began, and destroy its copy of the old board's link key before the "wait" ends. Releases are entered again last; a forgotten one costs only duties.
- **A machine that can't be reached** counts as having confirmed a stop or a last epoch only from the moment you have seen it switched off, and only as long as it stays off or no longer has the old board's link key: destroy its copy before it runs again. For a planned change, `X` must be at least the epoch at that moment + `N` + 1; otherwise hold another ceremony with a later `s` [search].

**A session** is opened by the board, for each server apart. Both sides add fresh random numbers, and from these and the link key come two session keys, one for each direction. The board also adds a counter of its sessions (`SESS`, 6.5), so a session can't be played back. Messages are numbered and encrypted with AES-256-GCM; the board takes only the answer to its latest request. All answers of one server have the same length, so the host can't pick out a "stop" and drop it.

### 9.2 Keys come and go

**A start is every entry into the firmware, whatever the cause:** power, a reset by software or the watchdog, the reset pin, a sagging supply. Before the board listens to the host it clears its RAM, resets the units for cryptography and USB, starts its clock and runs the start procedure of 6.6. So nothing from the run before is used: no package, session, epoch, random number or opened secret. The test firmware doesn't do all of this yet.

**After a start the board has no keys.** It asks the vault for its package, checks it, and keeps it in RAM **still encrypted.** Each operation opens the one secret it needs and wipes it.

**The board drops the package, both sessions and the limit** when:
- no word from the oracle was accepted for `N` epochs;
- the oracle says "stop";
- the oracle names an impossible epoch (9.3);
- the host asks it to forget. That needs no signature, because it does no more than pulling the cable;
- its crystal stood still;
- it starts again, for any reason.

Then it needs both again, each in a new session. An entry that was open is burnt. Nothing is written to the flash by this, so a host that causes it again and again wears nothing out.

**After a power-off: under review.** Either the board gets its keys back at once and the operator is only told, or the oracle waits for a person's yes, because a restart may mean that the board was carried away.

### 9.3 The limit

**The oracle names the present epoch, never a length of time. The board signs up to that epoch plus `N`.** Words held back gain a host nothing, because each names an epoch [search]. The host asks about once a minute. Other answers the oracle can give: "stop"; "wait", which means no epoch yet and changes nothing on the board; and, with the epoch, the board's last epoch in a planned change (10.1). Once that is set, every word to this board carries it, so a board that forgot it learns it with the next word. The board doesn't sign past it.

**The board judges the oracle by its crystal.** It takes the first word after a start, or after the crystal stood still, as it is. Each later one must fit the time that has passed since that first word, never since the previous one, give or take one epoch. One that doesn't means that the oracle lies: the board drops its keys and tells the host.

**What it can't see:** a first word that is too high. Only the host sees that, from its own node.

**How long a hostile host can silence a key:** it can have the board sign up to the limit, so the marks run ahead by at most `N` + 1 epochs. The key waits until the present has caught up. Its votes also need a justified source at least as high as the last one: no extra wait if the chain justifies on time, otherwise until it does.

### 9.4 Who notices what

| Who | Notices | Does |
|---|---|---|
| Board | an impossible epoch | drops its keys and tells the host |
| Host | the oracle's epoch differs from its own node's by more than one, or the board says that the oracle lies | cuts the board's power, stops carrying the oracle's messages and calls the operator. With a signer whose power it can't cut, it asks that one to forget its keys |
| Host | the oracle is silent | calls the operator. Signing goes on until the limit runs out |
| Oracle | a board is silent, restarts, loses its keys, signs more than its duties, or its writes are cut | calls the operator by its own route |

With every request the board sends the oracle a report: why it last lost its keys, each key's marks, its counts of refusals and cut writes, its version. **The host is believed when it says that the oracle lies.** A hacked host that lies about it silences only its own board.

**What nobody notices:** an oracle that names the right epoch and ignores a stop, and a copied link key until it is used. The rule for a board whose whereabouts are unknown (10.2) is made for the first.

### 9.5 Restarts and outages

- **Restart:** the board runs the start procedure of 6.6, then opens both sessions. If the oracle or the vault can't be reached, it stays silent.
- **The oracle is down:** every board goes on for up to `N` epochs, then stops. **The vault is down:** running boards don't notice; a restarted one waits.
- **Clock changes on the host** have no effect: nothing on the board reads the host's time.

### 9.6 New firmware

**No board is updated while it is set up,** that is, while it holds settings and marks, whether or not it has its keys just then. A new release goes onto another board, and the keys move there by a planned change (10.1). So no update passes through the host.

**Open:** whether a wiped, locked board can take a new release at the offline machine, or whether a new release means a new board for about $14. The first needs a small boot stage of our own that checks the release's signature and refuses older ones; the second may need none. No board is locked before this is settled.

---

## 10. Changing or losing a board

**Nothing moves from board to board.** The old signer is closed, and the key starts on another one from the safe. All the rules here serve one sentence: **no epoch has two signers.** Then no leaf is shared and no two votes or blocks conflict.

**How a key starts.** Each key gets a first epoch `s` at the ceremony. Its last source, last target and last payload-timeliness epoch are set to `s − 1` and `next_leaf` to `base + 2` of epoch `s`, the first leaf of the third kind in 6.1, so no leaf of an earlier epoch is used. No block, envelope, preferences or payload-timeliness vote is signed for a slot before epoch `s`. No marks have to come from the old board. **`s` is never below any `s` this key had before,** also on a board that never signed: an earlier board with a longer limit could otherwise still reach into the new one's epochs. All keys that come to a board by a planned change get the same `s`. A key that never signed a duty **and was never on any signer** starts at the present epoch. If it was on one, 10.1 or 10.2 applies, also if you believe that it never signed.

### 10.1 A planned change: no gap

For a new release, other settings, or a board at the end of its two years.

1. **Ceremony for the spare board,** with an `s` some hours ahead: more than `N` + 2 epochs, and time to plug the board in and check it. Choose one in which none of the keys proposes in the first slots: preferences for those can't be signed an epoch before.
2. Plug it in beside the old one. It opens its sessions and reports; the oracle answers "wait". See that it is healthy.
3. **Enter the old board's last epoch, `X = s − 1`, at every oracle machine.** If the keys come from several old boards, do this for each of them. A machine takes `X` only if it is at least its own epoch + `N` + 1; if it ever gave this board a higher epoch than its present one, it counts from that. **`N` is the old board's limit,** also if the new one has another. A last epoch is never raised or removed.
   **Only when every machine has confirmed, enter `X` at the host and release the new board at each machine.** If it were released earlier, a hostile host could join the new board to a machine that has released it, and the old one to a machine that hasn't capped it. Whoever is interrupted during this goes on where they stopped: a release or a host entry still missing costs only duties. But if the change was given up in between, nothing more is released.
   If a machine refuses because it is too late, don't release the new board anywhere: take it out of the host's list at once and mark its id as ended, there and in the journal; wipe it and hold another ceremony with a later `s`. A machine that already holds the lower last epoch keeps it, and counts as having confirmed. The old board may then stop before the new one starts, and the keys are silent in between.
4. Up to `X` the host sends duties to the old board, from `s` on to the new one. It goes by the operator's `X`, never by the oracle's word.
5. After `X`: stop the old board at the oracle and the vault, unplug it and wipe it at the offline machine. It is the next spare.

**If the new board fails after step 3,** the old one still stops at `X`, and the failed one now counts as an old board too: it was released and may have signed from `s` on. Close it by its row of 10.2, with its own limit. The next board starts at the highest of what that row gives and this `s`.

**No vote is lost if the chain justifies epoch `X` on time.** If not, the new board waits for it.

It holds with a hacked host, and with a hacked oracle and an honest host [search]. The order of step 3 was searched with two oracle machines, more than two weren't. **It doesn't hold if both are hacked** (section 2).

**The host picks the signer by epoch:** from its `s` to the last epoch the operator entered. Closing a signer by 10.2 ends its range at once, and the operator enters every closing at the host as well. The host knows a signer by its board id, which is new at every ceremony, never by its port, and learns from it which public keys it holds. A new id is a new signer. The id of a signer that was closed by 10.2, is past its `X` or was given up is marked as ended, and an ended id is never taken in again. If two connections show one id, the host asks both for it again and closes for good the one that doesn't answer. If both answer, neither is asked for a signature until the operator has removed one. If no signer may sign for an epoch, or two might, it asks none and calls the operator. No signer takes over by itself. Three rules go with it, for an honest host and one hacked oracle machine:
- **A signer is taken into the host's list only if its `s` is above the last epoch the key was signed for here** [search: breaks without it]. That is asked once, not when a signer in the list connects again.
- **A signer that isn't connected keeps its range,** so two ranges still mean that nobody is asked [search: breaks without it].
- **The list and that last epoch are on the disk,** the epoch before the request goes to the signer. Forgetting the epoch broke in the search; the rest is reasoning. A host set up anew or restored from a backup takes its list from the journal. It sends no duty of the epoch in which it first starts with that list or of an earlier one. So check its clock before that start: a wrong one is kept. Never put an old copy of the list back.

Two more came up when we built the part of the host's program that picks the signer. It isn't published yet. On a local network it moved eight validators of a patched Teku from one software model of the board to another, each epoch on one board only. That was with the test firmware of the older design, without an oracle.
- **A duty more than one epoch ahead of the host's clock is refused before its epoch is written down.** Otherwise one wrong request would shut out every later spare, by the first rule. A host clock that is two or more epochs slow refuses honest duties until it is set right.
- **A key that a signer in the list shows for the first time,** because it was unreadable before, **is asked the first rule.** If it fails, only that key stays out. A key already listed for that signer isn't asked again.

### 10.2 A lost board

`N` is always the old board's limit.

| The old board | It is closed when | The key's first epoch `s` |
|---|---|---|
| in hand; it came up sound, this key's record was readable, and it was wiped at the offline machine | the wipe is complete | one above the highest epoch in its record |
| in hand but frozen, or dead, or this key's record is damaged | it has no power, seen with your own eyes, **and** every oracle machine has confirmed the stop | the epoch at the later of the two moments, + `N` + 2 |
| stolen | every oracle machine has confirmed the stop | the epoch then, + `N` + 2 |
| whereabouts unknown | the same, **and** its old host is switched off | the epoch at the later of the two, + `N` + 2 |

- **Never below an `s` this key had before,** whatever the row gives (see above).
- **Release the new board at the oracle** (9.1) only once the old one is closed. An old board that has a last epoch `X` at every oracle machine (10.1) needn't be closed first, if the new one starts above `X`.
- **If a new board was already set up when the old one was lost,** release it only if its `s` is at least what this table gives, for every key on it. Otherwise wipe it and hold another ceremony.
- **For a signer in software** "no power" means: the program is seen ended and its opening key (10.4) is destroyed, or its computer is off. If it was joined by ssh and its whereabouts are unknown, that connection has to be cut as well.
- **Stop it at every oracle machine and at the vault, also if it is dead.** A board that looked dead could be plugged in again at a hacked host.
- **The clocks** of oracle and offline machine may together be wrong by less than one epoch. An oracle whose clock ran ahead has raised the board's limit with it, and setting the clock right doesn't lower that. So each oracle machine keeps, for each board, the highest epoch it ever gave, on its disk and written before it answers. It names that epoch when it confirms a stop, and the epoch goes into the journal. If it is higher than the present one, count from it, here and in the check of `X` (10.1). If the number is lost or comes from a backup, take the most that clock can have been ahead. A machine whose clock jumps ahead by more than an epoch gives no epoch and calls the operator: a wild value, once kept, would hold up every later change. This too is reasoning.
- **If the old host can't be reached** and nobody can switch it off: **under review.** Our advice is to wait until somebody can.

**How long the key is silent:** in the first row for the ceremony, unless a hostile host had the board sign ahead. In the others, with a limit of one hour, **a little over an hour** (64 to 70 minutes, calculated) from the moment the old board is closed. Noticing the loss comes on top, and votes wait longer if the chain doesn't justify epochs on time. A shorter limit makes it shorter, but then a shorter outage of the oracle stops every board.

**A stolen board** holds no validator key once it is without power, and the stopped vault gives it none.

**If a server was broken into:** after the oracle, every board gets a new ceremony with new link keys, and each is wiped first; those you can't get at are switched off first. After the vault, the same can wait for a planned date, but until then a stolen board can get its package, and only the oracle stands in the way. After the offline machine or the safe, the keys are out and the validators have to exit.

### 10.3 The journal

A plain list on the offline machine: each ceremony and wipe with the board's id, each id that has ended, each key's `s` and limit, when and how a board was closed or its last epoch `X`, **which oracle machine confirmed each stop and each `X`, or was seen off or had its link key destroyed instead, and when,** each release, and every leaf spent on a registration, **before** it is used. It helps the operator and forbids nothing. If it is lost, the operator has to know the old board's limit, the highest `s`, and when the board was stopped. If an oracle machine or the vault then has to be restored too, first destroy every link key on it, also those of boards you no longer have; then every board gets a new ceremony.

### 10.4 The signer in software

The signer's code isn't tied to the board. The same core can also run as a program. **That program isn't built yet;** only the software model of the board, which shares this code, has signed in our tests. It needs no rules of its own for epochs, leaves and votes: it is **a spare board without hardware,** with its own ceremony, first epoch, link keys and package, and it takes over and hands back by 10.1 and 10.2.

**The order of choice when a board has to be replaced or is away for a while:**

| | Where it signs | What is given up |
|---|---|---|
| 1 | **a spare board** | nothing |
| 2 | **a program on a neighbour computer,** joined to the host by a serial cable | the chip's protection and its counter. Whoever takes that computer while it runs, or breaks into it, can read the key. **Each start costs about an hour of silence** (below) |
| 3 | **a program on the host itself.** The last resort | all of that, **and root on the host gets the key.** A copy taken in those hours is good for ever; removing the key later doesn't undo it |

**The neighbour computer.** Over the serial cable root on the host reaches it only as it reaches a board, so the key stays away from the host as long as our program has no hole that the stream can reach. The part that reads the stream has to be attacked with random input before use; that isn't done. Besides:
- It has this one task and no network, only a serial line to the host (two adapters and a null-modem cable). Nothing else answers on that line, also not while it starts: no login, no console, no boot loader, no BIOS. Remote management is off. Oracle and vault reach it through the host, as they reach a board.
- Its opening key (below) is typed at its own keyboard, never through the host.
- Changes come on a stick written at the offline machine.
- A virtual machine doesn't count: whoever runs the machine under it reads its memory.
- **ssh can carry the stream instead, and that is weaker.** The host then reaches an ssh server and the system behind it, and the key is safe from the host only as long as those have no hole. Use a cable between the two and no other network, and a login that runs one fixed command and nothing else.

**What is the same as on a board:** the duty rules, the leaves, the limit, oracle and vault.

**What differs:**
- **After every start it waits.** A computer has no counter outside its disk, and a disk may lose what it has confirmed. So at a start the program trusts no file about what it has signed. Each key goes on only at the first epoch it hears from the oracle + `N` + 2, or at its `s` if that is later, and before it signs anything its marks are raised to those of a key that starts there. This is the rule for a dead board, used on itself. It holds with the program's marks gone altogether [search, in two models: one with the marks gone and one restart, one of the epochs alone with any number of restarts]; going on at once doesn't. It needs the oracle's words after the start to be no more than one epoch lower than those before. If the oracle's clock ran ahead by an epoch or more and was set right, start the program only once the present has reached the highest epoch the oracle ever gave. With a hacked oracle and a hostile host, the case we don't cover, this signer alone can use a leaf twice.
  - **The price: about an hour of silence,** with a limit of one hour, **after every start:** a power cut, a crash, an update of that computer.
  - **When it takes over by 10.1,** it hears its first epoch only when it is released. So choose `s` that far ahead: release it at epoch `s` − `N` − 2 or before (`N` is the program's own limit here), or the first epochs have no signer.
  - In return an older file put back does no harm, and no signature waits for the disk. While it runs, its memory is the record. It still writes each record to the file, and at a start the higher marks count; an unfinished entry is burnt, as on a board.
- **Its settings and sealed secrets** are in a file of their own, never written again after the ceremony. If it is lost, the program is a dead board (10.2).
- **Never two programs at once on one set of files or its copies.** Before it reads anything it takes a lock (`flock` or an open-file-description lock; an ordinary `fcntl` lock is lost too easily) on that settings file, which is never renamed or replaced, so a second start fails while the first program still lives. It can't see a copy. So the copy that brought the settings from the ceremony is destroyed after the first start.
- **Restored memory is no start,** so nothing waits and the old marks come back with it: a leaf twice and a double vote, even with an honest host. So no snapshot of a virtual machine with its memory, no hibernation and no process checkpoint while the program runs. On a host that is itself a virtual machine this is the operator's to ensure.
- **The key that opens its secrets** is entered by the operator at each start and is only in RAM. So is the package. Until someone enters it after a power cut, the keys are silent, and the wait above comes after that. No validator key lies in the clear on the disk. For that, swap, core dumps, sleep and hibernation must be off. Root on that computer can read it from RAM. **If a computer that is switched off is stolen, this opening key is the only barrier:** with the file it opens the link to the vault, and a hacked host may have recorded the package on its way. So it never travels or lies together with the file.
- **Its clock** must go on counting while the computer sleeps, and the host must not set it. **Its secrets** come from one random source, the offline machine's, not from two as in 5.2.
- **It says that it is software,** in its state and in its reports to the oracle. Settings made for a program are refused by a board, and the other way round.
- **Mainnet:** a board must be locked for it, and a program can't be. Only the software build has that exception.

**Closing a program:** end it, stop it at the oracle and the vault, delete its files and destroy its opening key. Its record isn't trusted for a last epoch, so the first row of 10.2 is never for a program: it counts as a dead board unless its end was planned (10.1).

**If somebody may have copied the key** from that computer's memory, closing the program isn't enough, and no other signer may take the key over: exit the validator.

**If a board dies without a spare,** a program doesn't shorten the silence of 10.2: nobody can tell from a dead board what it was made to sign. It saves the days until a new board arrives.

### 10.5 Two boards with one key

Outside the model, but this is what happens. **Sooner or later the validator is slashed:** both vote and propose in the same epochs, neither sees the other, and one day they sign different votes or blocks. **And the key is spoiled for good:** they then use the same leaf for two messages, which can let others forge that key's signatures. What is left is to stop both and exit the validator.

### 10.6 What changed for better and worse

| | Older design | This one |
|---|---|---|
| a board dies | its keys are silent for 60 to 90 days | a little over an hour after it is closed, with a limit of one hour and a replacement ready |
| a planned change | the key moves, encrypted, from board to board | no gap, by epoch |
| every month | the operator renews each ceiling | nothing |
| a stolen board, without power | holds the keys, sealed | holds none |
| copies of a key | none outside the boards | **one in the operator's safe;** for an imported key also its keystore and mnemonic; while a program signs, also that computer's memory |
| servers to run | none | **two. Without them no board starts** |
| one key on two boards by mistake | conflicting votes | conflicting votes **and a spoiled key** |
| a power cut in the middle of a vote | the vote can be signed again | **that vote is lost** |
| hacked host | no slashable signature | the same, **unless the oracle is hacked too,** or the key was ever in a program on a host that was hacked then, which going back to a board doesn't repair, or in a program reached by ssh whose computer has a hole |

---

## 11. Speed

**Measured on the real board on 29 December 2026** at 160 MHz, with a test key of 2^23 leaves and the search on an Apple M5 Pro laptop: one signature 42 ms (median of 64 in a row, 38 to 71 ms), 35 ms of it on the board; the first after a restart 57 ms once the board is up. [Details and how to repeat it](../leanxmss-bench/). That firmware writes its records to flash but doesn't read them after a restart. It had no rules, no sealed key and no hardware counter.

**Not in these numbers:** a full-size key, whose path is nine hashes longer; opening the secrets, the counter, parsing and the rules; the 0.3 s when the log changes its segment; and after a restart the two sessions. **Seen with the test firmware on the local network** of 7.6, not a benchmark: BEGIN takes the board 0.02 s and for a block 0.35 s, most of it the VRF reveal; FINISH takes 0.05 s. From request to reply a block took 0.42 to 0.48 s. A self-built block needs a second signature for its envelope, about 0.1 s more. We'll measure the finished firmware the same way.

One board signs one message after another.

**Over a serial line** the line itself counts. A vote moves about 3.2 KB and a block about 6.4 KB, both directions together: 0.28 s and 0.56 s at 115 200 baud. So 115 200 is enough for up to about 5 keys, and 230 400 for up to 10, tight unless the adapters' delay is set low. We assumed 3 s in a slot for all votes, and the 0.08 s a vote took the board. For the signer in software that time isn't known. 20 keys need 921 600 with the adapters' delay set low, and not every converter can do that. All this is calculated, nothing measured.

**On the host, per key:** the public tree, about 0.5 GB for ten years of leaves by our estimate, and about 320 MB of VRF nodes. If they are lost, the offline machine makes them again.

---

## 12. Later: a cluster

Not part of SOLO, and we promise no date. Several boards on different hosts will have to agree before one of them signs, so that a signer can fail without waiting for a person. We are working on four boards of which three must agree. It would use the same kind of board and share the signing core with SOLO, with its own firmware image. SOLO has no voting and no switch to such a mode.

---

## 13. Open points

**Under review, and may change this text:**
- **After a power-off:** keys at once, or after a person's yes (9.2).
- **An old host nobody can switch off** (10.2).
- **Importing a key that has signed elsewhere** (5.4).
- **New firmware on a locked board,** the boot stage and TrustZone (9.6).
- **Where the search runs** (7.3). Today the host searches. This depends on the chip (1.1).
- **A proof for new validators after the switch** (5.3).
- **Where the line for physical access lies** (section 2).
- **Tying the fee recipient into blocks with an outside bid** (7.1).
- **Requests for blocks in the remote-signing API** (7.6).
- **A fork that changes the length of an epoch** (7.1).
- **The signer in software after a start:** wait, as written here, or go on at once from a disk that has passed power-cut tests (10.4).
- **How the safe is kept:** how many copies, who opens it, how a dead copy is noticed. The offline tool has no specification of its own yet.

**To be tested on real boards before anything is locked:** that the counter and the registers keep their values on the cell and through a change of cell; that only our firmware can step the counter; writing past a cut word; an interrupted erase; how long a wipe takes; the crystal's accuracy; the whole lock order up to its last step; power cuts at every point of a commit, a ceremony and a wipe.

**Not settled either:** the admin key's signature scheme (we propose ML-DSA-65) and who keeps the release keys.

**What the small models don't cover:** the encrypted sessions and their counter, the waits after cut writes, the sealing generation, the check of every address in the manifest, damaged flash, a sagging supply together with old flash put back, random values in the backup area's own settings, the alarms, the layout of the record in flash, more than two oracle machines, a fork that changes the epoch, clocks beyond the bounds named here, and everything about the signer in software but its wait after a start. They show that the rules fit together within small bounds, not that an implementation is right.

**Before we recommend mainnet:** three months of continuous duties on a test network, a peer audit of the code that decides what may be signed, and an outside cryptographer's review of the host search (7.3).

**No claim of conformance with NIST SP 800-208.** It forbids exporting private keys even encrypted, and the safe and the package do that.

**If Ethereum chose PQ Gasper instead of PQ Orbit,** leaves would follow from the message, and keeping two signers in different epochs would no longer be enough. This design doesn't cover that case. It would need another one, which our application says we would make; only an outline exists.
