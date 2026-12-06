[eth-hw-signer](../README.md) › [Docs](README.md) › Slashing protection

# Slashing protection

> **Status: design.** The EIP-3076 rules run in the host's signing core. The board's floors, the bound written ahead and the other limits on this page are specified, not yet implemented on a board.

The board, not the host, decides whether a signature could be slashable. It keeps exact floors per key in RAM and, in flash, a bound written ahead that covers them; before it releases a signature beyond the bound, it writes a new bound first; and it never takes floors from the host. This page covers the floors, what a power loss costs, the far future, CLUSTER's start-of-run floor and the host's own second line.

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

When a key moves to another board, its floors come **only** from the old board's signed retirement record, or in CLUSTER from the start-of-run rule below. **Never** from the host's database, an EIP-3076 history or a status the host reports: a compromised host could make the old board sign X and hide it, and the new board would then sign an attestation that surrounds X.

## The far future

A compromised host may ask a board to sign duties far ahead.

- **Both modes: jump limit.** The board refuses a target or slot further than a set distance from its current floor (default 225 epochs). After a long outage the operator raises it once by command. One request cannot push the floor further than that; repeated requests from a compromised host can step it further, one jump at a time. That costs missed duties and pre-signed future duties, not a slashing, as long as the board's flash is not rolled back.
- **CLUSTER also checks time.** A board refuses a slot later than its trusted time plus a horizon of 2 epochs, where trusted time comes from a quorum of signed time sources. See [modes.md](modes.md#time).
- **SOLO uses no time at all.** A single board has no clock it trusts and needs none; its only far-future protection is the jump limit.

## CLUSTER: the start-of-run floor

When a CLUSTER board starts a new run of lease terms (its first lease, after a gap, after a takeover, after a planned move), it raises every key's floor to the start of that term and writes it before its first signature. Together with "the attestation's target must be the slot's own epoch", this is what keeps a takeover from producing a surround or a double vote, without passing any history from the old holder. The same rule replaces any exchange of floors at a planned handover.

**Why.** Let board P sign `x` in term `Tp`, and board Q sign `y` in a later term `Tq`. Q's run containing `Tq` started at some term `R ≤ Tq`, and Q held every term from `R` to `Tq`. While the arbiter is not physically attacked and fewer than q time sources lie, the voter rule gives at most one holder per term, so `Tp < R`. A board signs only under a lease for the slot's term, and the attestation's target is the slot's own epoch with the source not above it, so `x.source ≤ x.target` and `x.target` lies inside `Tp`; the start-of-run floor puts `y.source` at or after the start of `R`:

    x.source ≤ x.target < start(R) ≤ y.source ≤ y.target

So the targets differ (no double vote), neither vote surrounds the other, and the block slots differ. The new holder needs none of the old holder's history; waiting before a takeover affects availability, not safety.

```mermaid
flowchart LR
    P["Board P holds terms … Tp<br/>signs x: x.target inside Tp"] --> G["one holder per term<br/>(voter rule; arbiter and time quorum honest):<br/>Tp is before R"]
    G --> Q["Board Q starts a run at term R<br/>floor raised to start(R), written first"]
    Q --> Y["Q signs y in Tq ≥ R:<br/>y.source ≥ start(R) > x.target"]
```

*Specification: FR-64, FR-67, FR-69, FR-70, FR-71; the conditions are L-56 and L-60 (see [modes.md](modes.md#where-cluster-can-fail)).*

A CLUSTER board also takes, at load, the higher of its own floors and the floors the service holds for that key: floors each board of the pair reached, signed by that board's identity key. The service can only raise a floor, never lower or invent one; see [modes](modes.md#the-service).

## The second line on the host

The host service keeps its own EIP-3076 database: at most one signature in flight per key, recorded before it goes to the board, with interchange v5 import and export. It is independent of the board and never gives the board its floors.

## Other limits in the board

- Rate limits on signatures that cannot be slashed (sync committee, selection proofs, registrations), so a stolen running board cannot pile them up.
- After a key's first load, signing starts no earlier than two epochs later, and the operator guide requires the validator client's own doppelganger protection.
- **Policy is a fixed table** that only narrows: the fee recipient (set at import, changed only by M-of-N), the gas-limit range for registrations, per-type switches. A builder registration with another fee recipient is never signed. Bad input gets a soft refusal with a code, a rate limit and an alert; it never wipes keys.
- The watcher reads the board's signed status with its own nonce and compares the floors with the chain from its own node. Floors more than 2 epochs ahead of the head, or a flash bound more than 10 + 2 epochs ahead, raise a "signed ahead" alert.

## See also

- [Modes](modes.md): leases, votes and time in CLUSTER.
- [Key lifecycle](key-lifecycle.md): power loss and what survives it.
- [Threat model](threat-model.md): a host that steps floors ahead.
- [Specification](specification.md), §6.1 and §8.
