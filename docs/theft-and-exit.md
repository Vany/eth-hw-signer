# Theft and exit

Status: design. The exit path passes in the software model; nothing here has run on hardware.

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
- a board not physically found within a set time (default 24 h; 72 h for a remote site);
- a broken seal or a failed on-site check;
- a board that has zeroed its own identity key;
- a signature on chain that is not in the board's own floors.

Symptoms of the host alone are not doubt. The deadline is a limit, not a required wait: the exit can start earlier.

On theft or doubt, in parallel:
1. revoke the board at the key server, and mark its keys burned;
2. exit: broadcast the pre-signed exit, or send an EIP-7002 request (for Lido CSM operators, through the Ejector);
3. never load this key into any signer again. A replacement validator gets a **new key**.

The exit must be **confirmed**: the chain shows an `exit_epoch`. A validator can be slashed until `withdrawable_epoch` = `exit_epoch` + 256 epochs (~27 h), so until then there must be no second signer of that key anywhere. The exit counts as done only when a watcher sees the withdrawable epoch pass on chain.

Why this is safe: until withdrawable, a stolen board signs only what its own floors allow, and no other signer of that key exists, so there is nothing to pair its signatures with. In the software model the theft-and-exit path showed **no slashable pair in 720 runs**; disabling the guards does produce pairs, and the checker catches them.

## A young validator

An exit, or an EIP-7002 request, is invalid before `activation_epoch` + 256 epochs (`SHARD_COMMITTEE_PERIOD`), and an early 7002 request is dropped silently. An exit is also refused while partial withdrawals are pending. Our exit watcher holds the pre-signed exit and any Ejector request until then, then submits and retries until `exit_epoch` is set. Protocol limits apply: 16 exits per block, 16 EIP-7002 requests per payload.

## The site condition

The STM32U585 is a general-purpose microcontroller with TrustZone, not a secure element. We don't claim the chip can't be opened. Our position: opening it is slow, and the operator exits in time. The condition a site must meet is

> time to extract the key from a board on site > detection + the rest of the activation period (young validators) + the exit queue + 256 epochs

The exit queue is not ours. On 2 December 2026 (13:28 UTC, read from a public beacon node and validatorqueue.com) a new exit waited about 9 days; the longest so far was about 46.6 days (12 September 2025, validatorqueue.com history). The wait is the queue plus 256 epochs (~27 h) until the key can no longer be slashed. When the queue is long, the margin rests on the site, not the chip: we watch the queue and, above a set length, tighten physical protection so that detection takes minutes. We have no measured lower bound for the time to extract a key from the chip.

A thief gains nothing either way: rewards and withdrawals don't go to them, so a slashing would be damage, not theft.

## Still open, and stated as such

- Rollback or cloning of a board's flash by someone with physical access is closed only by a hardware monotonic counter, which we still have to test. Until then any physical access counts as doubt, which means exit.
- None of this runs on hardware yet. The key wipe on a broken session, the tamper sensor and the stolen-board case are acceptance tests for the first hardware milestone.
