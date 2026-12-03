# Slashing protection

Status: design; the rules run in the signing core and the software model, not yet on a board.

## The floors in the board

For each key the board keeps floors and refuses anything at or below them:

- **blocks:** only a slot above the last signed slot;
- **attestations:** a target above the last target, and a source not below the last source;
- **one attestation per key per epoch.**

The floors are written **before** a signature leaves the board; a crash in the middle of the write counts as signed. The rule does not depend on any clock or on the host. A repeated identical request returns the same signature; a different request for the same slot or target is refused for good.

## Floors in flash, written ahead

Writing flash for every signature would wear it out with hundreds of keys. So the board writes a **bound ahead** into flash: the current epoch + 10 (for blocks, + 320 slots), and keeps exact per-key values in RAM. When signing reaches the bound, the board writes a new one first and only then releases the signature. Flash is written about once in 10 epochs, and wear does not grow with the number of keys. Bounds are appended as new 128-bit words in an erased page, so a page is erased once per ~512 bounds.

### Cost of a power loss

After an unclean power loss the board treats everything up to the bound in flash as already signed. **The cost is missed duties, never a slashing:** the board refuses until the chain passes the bound, up to 10 epochs (~64 minutes), about 5 on average. A clean stop and a wipe on a lost session cost nothing, because the exact values are written first.

The board never raises its floors "just in case" at power-on; flash is the truth.

## Where floors come from when a key moves

When a key moves to another board, its floors come **only** from the old board's signed retirement record, or in CLUSTER from the start-of-run rule below. **Never** from the host's database, an EIP-3076 history or a status the host reports; floors taken from the host's history allowed a surround in our model.

## The far future

A compromised host may ask a board to sign duties far ahead.

- **Both modes: jump limit.** The board refuses a target or slot further than a set distance from its current floor (default 225 epochs). After a long outage the operator raises it once by command. One request cannot push the floor further than that; repeated requests from a compromised host can step it further, one jump at a time. That costs missed duties and pre-signed future duties, not a slashing, as long as the board's flash is not rolled back.
- **CLUSTER also checks time.** A board refuses a slot later than its trusted time plus a horizon of 2 epochs, where trusted time comes from a quorum of signed time sources. See [modes.md](modes.md#time).
- **SOLO uses no time at all.** A single board has no clock it trusts and needs none; its only far-future protection is the jump limit.

## CLUSTER: the start-of-run floor

When a CLUSTER board starts a new run of lease terms (its first lease, after a gap, after a takeover), it raises every key's floor to the start of that term and writes it before its first signature. Together with "the attestation's target must be the slot's own epoch", this is what keeps a takeover from producing a surround or a double vote, without passing any history from the old holder. Removing either rule in the model produces slashable pairs. See [standby-protocol.md](standby-protocol.md#3-the-take-over-floor).

A CLUSTER board also takes, at load, the higher of its own floors and the floors the service holds for that key: floors each board of the pair reached, signed by that board's identity key. The service can only raise a floor, never lower or invent one; see [modes](modes.md#the-service).

## The second line on the host

The host service keeps its own EIP-3076 database: at most one signature in flight per key, recorded before it goes to the board, with interchange v5 import and export. It is independent of the board and never gives the board its floors.

## Other limits in the board

- Rate limits on signatures that cannot be slashed (sync committee, selection proofs, registrations), so a stolen running board cannot pile them up.
- After a key's first load, signing starts no earlier than two epochs later, and the operator guide requires the validator client's own doppelganger protection.
- **Policy is a fixed table** that only narrows: the fee recipient (set at import, changed only by M-of-N), the gas-limit range for registrations, per-type switches. A relay registration with another fee recipient is never signed. Bad input gets a soft refusal with a code, a rate limit and an alert; it never wipes keys.
- The watcher reads the board's signed status with its own nonce and compares the floors with the chain from its own node. Floors more than 2 epochs ahead of the head, or a flash bound more than 10 + 2 epochs ahead, raise a "signed ahead" alert.
