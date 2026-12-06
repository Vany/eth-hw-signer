[eth-hw-signer](../README.md) › [Docs](README.md) › Theft and exit

# Theft and exit

> **Status: design.** Nothing here has run on hardware.

A stolen board should come up empty and unable to get its key back without its rack host, and not at all once revoked; and a doubtful one is not argued with: its keys exit. This page lists the layers a thief has to get through, what counts as doubt, how an exit is done and confirmed, and the conditions a site must meet.

## Layers against a stolen board

To get a key loaded, a board has to pass all of these (details in [key-lifecycle.md](key-lifecycle.md#loading-a-key)):

1. **its identity key**: the key server answers only a registered board's signed challenge;
2. **its pinned rack host**: the board loads keys only inside a session with the one host whose key it holds, and that host holds the board's unlock key;
3. **the rack's address**: the key server answers only requests from the rack's allowed address; any other address is refused and raises an alert;
4. **revocation and hold**, set by the operator at the key server;
5. **self-revocation on tamper**: an opened case destroys the board's identity key.

Honestly, in practice this means a thief needs **the board plus control of the rack host**, and only until the operator revokes. The window is the time from the alert to a human revoking, which is why the alert path to administrators is a requirement and runs two ways: from the host service and from an independent watcher.

**A board taken out of its rack is empty.** The key lives in the board only inside the authenticated session with its rack host; unplugging, a USB reset, a power loss or a broken session wipes it, and a reload needs all the layers above.

**An attack in place**, on a board still in its rack and still in session, either working on it there or relaying its session elsewhere, is not stopped by the session rules. The locked rack, its alarm, and the board's tamper sensor are what stand against it. Racks must be locked, with a tamper sensor and an alert when any board disconnects; that is a requirement, not advice. The rack's own sensor raises an alert, and the operator revokes.

## When in doubt, exit

Every key gets a **pre-signed voluntary exit** (EIP-7044), made before its first duty and kept in two encrypted offline copies.

**Doubt is a fact in hand,** not a feeling about the host:
- a board not physically found within a set time (default 24 h; 72 h for a remote site; 4 h if the monotonic-counter test fails);
- a broken seal or a failed on-site check;
- a board that has zeroed its own identity key;
- a signature on chain that is not in the board's own floors.

Symptoms of the host alone are not doubt. The deadline is a limit, not a required wait: the exit can start earlier.

```mermaid
flowchart LR
    D["Doubt: a fact in hand<br/>(board not found in time, broken seal<br/>or failed on-site check, zeroed identity key, a signature on chain<br/>not in the board's floors)"] --> R["Revoke the board at the key server;<br/>mark its keys burned"]
    D --> X["Exit: broadcast the pre-signed exit,<br/>or an EIP-7002 request"]
    D --> N["Never load the key<br/>into any signer again"]
    X --> C["Confirmed: exit_epoch on chain"]
    C --> W["Done: a watcher sees the<br/>withdrawable epoch pass"]
```

*A young validator's exit is held until it becomes valid ([below](#a-young-validator)); in CLUSTER the board is also re-pinned at the arbiter and the partner ([modes.md](modes.md#failures)). Specification: FR-59, FR-61, FR-75, FR-80, FR-103.*

On theft or doubt, in parallel:
1. revoke the board at the key server, and mark its keys burned;
2. exit: broadcast the pre-signed exit, or send an EIP-7002 request (for Lido CSM operators, through the Ejector);
3. never load this key into any signer again. A replacement validator gets a **new key**.

The exit must be **confirmed**: the chain shows an `exit_epoch`. A validator can be slashed until `withdrawable_epoch` = `exit_epoch` + 256 epochs (~27 h), so until then there must be no second signer of that key anywhere. The exit counts as done only when a watcher sees the withdrawable epoch pass on chain.

Why this is safe: until withdrawable, a stolen board signs only what its own floors allow, and no other signer of that key exists, so there is nothing to pair its signatures with.

## A young validator

An exit, or an EIP-7002 request, is invalid before `activation_epoch` + 256 epochs (`SHARD_COMMITTEE_PERIOD`), and an early 7002 request is dropped silently. An exit is also refused while partial withdrawals are pending. Our exit watcher holds the pre-signed exit and any Ejector request until then, then submits and retries until `exit_epoch` is set. Protocol limits apply: 16 exits per block, 16 EIP-7002 requests per payload.

## The site condition

The STM32U585 is a general-purpose microcontroller with TrustZone, not a secure element. We don't claim the chip can't be opened. Our position: opening it is slow, and the operator exits in time. The condition a site must meet is

> time to extract the key from a board on site > detection + the rest of the activation period (young validators) + the exit queue + 256 epochs

The exit queue is not ours. The wait is the queue plus 256 epochs (~27 h) until the key can no longer be slashed. When the queue is long, the margin rests on the site, not the chip: detection within minutes and physical protection. We have no measured lower bound for the time to extract a key from the chip.

A thief gains nothing either way: rewards and withdrawals don't go to them, so a slashing would be damage, not theft.

## A board carried off powered down

A board that is off holds no validator key. To use it, a thief needs the identity key or the sealing key extracted from the chip **and** the key server to hand out a ciphertext, and revocation stops that. So the requirement is

> time to extract a key from the chip > time to detect the theft + time for administrators to decide and revoke

The administrators' target is to revoke within 12 hours of the alert. Lowering the readout protection by one fault is not enough: a persistent lowering makes the board burn its own identity key at the next power-on, and even at level 1 the protected flash and SRAM2 are not readable by debug (both *preliminary*: read from ST's reference manual, not tested on the chip; see [key-lifecycle.md](key-lifecycle.md#lock-check-at-every-power-on)). By design, reaching the key takes two faults or a laser; one fault, rated at up to a day for a prepared lab, gives only level 1. A lab can prepare in advance on bought chips, so only the time spent on the one stolen board races revocation. By analogy with the evaluation classes of the PSA certification scheme, that is up to about a week for a prepared lab; it lies outside the scope the chip was certified for and has not been evaluated, and none of these numbers is a measured bound. So the condition is plausible, **not proven**. It also holds only if the board's ciphertexts exist only in the key server's live store and its snapshots and backups, which are kept under the same access as the live store and for at most 7 days (default). They must never sit in a host cache, the import tool or a stray backup; any such copy turns this case into the site condition (exit). A snapshot still holds a revoked board's ciphertexts until it expires; reading it is the same breach as reading the live store, so an extracted KEK plus such a snapshot is the site condition (exit), not this case.

A board taken while running, or attacked in place, is the site condition above, not this case: revocation does not stop a running board.

## Still open, and stated as such

- Rollback or cloning of a board's flash by someone with physical access is closed only by a hardware monotonic counter, which we still have to test. If that test does not pass, a board not physically found within 4 h counts as doubt (instead of 24 h or 72 h), which means exit.
- None of this runs on hardware yet. The key wipe on a broken session, the tamper sensor and the stolen-board case are acceptance tests for the first hardware milestone.

## See also

- [Key lifecycle](key-lifecycle.md): loading a key, tampering, revocation and hold.
- [Threat model](threat-model.md): every attacker and what remains.
- [Modes](modes.md): revoking a board in a CLUSTER pair.
- [Specification](specification.md), §4 (theft layers, revocation and exit) and NFR-24, NFR-25.
