[eth-hw-signer](../README.md) › [Docs](README.md) › Modes

# Two modes: SOLO and CLUSTER

> **Status: design.** Both modes are specified; neither has run on a board.

Both modes share the board, the firmware, the signing core, the key lifecycle and the slashing rules. They differ in how many boards hold a key and what happens when one fails. Both ship together.

| | SOLO | CLUSTER |
|---|---|---|
| Boards per key | one | two, at two sites |
| Third party | none | a service at a third site: a machine with an arbiter dongle that holds no validator keys |
| Time | none | signed time from a quorum of independent sources |
| Board or site failure | missed duties until the key moves, or exit | the other board takes over within a few epochs, no human |
| Stolen or doubtful board | exit | exit; the board is also revoked and re-pinned at the arbiter and the partner |

```mermaid
flowchart LR
    subgraph SOLO["SOLO: one key, one board"]
        direction TB
        SH["Host"] --- SB["Board<br/>the only holder of the key<br/>no clock"]
    end
    subgraph CLUSTER["CLUSTER: one key, two boards"]
        direction TB
        HA["Host A"] --- BA["Board A<br/>(site A)"]
        HB["Host B"] --- BB["Board B<br/>(site B)"]
        D["Arbiter dongle<br/>(site C, no validator keys)"]
        BA <-. "votes" .-> BB
        BA <-. "votes" .-> D
        BB <-. "votes" .-> D
    end
```

*In SOLO a key has exactly one holder. In CLUSTER both boards hold the key, and a board signs a block or an attestation only while it holds two of the three votes for the term the slot falls in. Specification: FR-64, FR-72, FR-95, FR-101.*

## SOLO: one key, one board

Every key has exactly **one holder**. There is no standby, no failover and no arbiter, and the board uses no clock at all. A board with its own floors in flash cannot produce a slashable pair by itself; every path to slashing needs a second signer of the same key, and SOLO never allows one.

When a board fails:

| Situation | What happens |
|---|---|
| Board alive and in hand | The key moves with a retirement record (below). |
| Board dead and in hand | **Exit, by default.** A path where the replacement starts from conservative "blind" floors signed M-of-N is specified but stays off until the hardware tests of board identification and the tamper sensor pass. |
| Board stolen, missing, or in doubt | **Exit.** The key is never loaded anywhere again. See [theft-and-exit.md](theft-and-exit.md). |

A site failure is downtime. DVT on top of the signer is a separate product.

## Moving a key to another board

Used in SOLO for a planned replacement, and in CLUSTER when one of the pair is replaced. It is an operator ceremony: it needs the operator and their stored key.

1. **Stop and record, in one write.** The old board sets its stop flag and writes its exact floors for the key into flash as one atomic record. Otherwise it could sign once more after its floors were read, and that is a pair.
2. It wipes the key from RAM and hands out the **retirement record**, signed with its identity key. It can hand it out again from flash after a reboot.
3. **Re-import with the record's floors.** The key enters the new board the way it enters any new board: imported by the operator from their stored key. A ciphertext sealed for the old board cannot be opened by the new one. The new board refuses the import without the retirement record, checks the old board's signature on it, and takes its floors from it; the key server registers the new holder only with the record.
4. **One pending move per key.** The key server accepts no new reassignment of a key until the current target has loaded it and returned a **load acknowledgement**: signed with its identity key, carrying the hash of the exact load command it acknowledges and its device id. A repeated transfer of the same ciphertext returns the same acknowledgement, so a lost acknowledgement does not lock the key. A move therefore always has exactly one record, from the board that really held the key.
5. Reassignment itself is an M-of-N admin command, so a compromised key server cannot rewrite who held a key.
6. The old board's identity key is destroyed only after an administrator has confirmed the record is checked and stored twice.

A failed write of the retirement record is shown to the operator and can be retried. No record, no move: the validator exits. If the new board dies before it loads the key, the validator exits.

A retired board never loads the key again. A first assignment has no previous holder and must be signed by admin keys; the key server refuses a second first assignment of the same key. Every field the board or the key server decides on, or takes floors from, is signed.

## CLUSTER: two boards and an arbiter

```mermaid
flowchart LR
    subgraph A["Site A"]
        HA["Host A"] --- BA["Board A"]
    end
    subgraph B["Site B"]
        HB["Host B"] --- BB["Board B"]
    end
    subgraph C["Site C: the service"]
        M["Service machine<br/>(relays, keeps records;<br/>never votes)"] --- D["Arbiter dongle<br/>(votes, no validator keys)"]
    end
    BA <-.->|"votes, heartbeat, floors<br/>(end-to-end channel)"| C
    BB <-.->|"votes, heartbeat, floors"| C
    BA <-.->|"votes"| BB
```

Each key is loaded on **two boards at two sites**, in one import ceremony: two ciphertexts, one sealed for each board, kept by one key server under one key record.

The **arbiter** is a locked dongle (a board of the same kind, with no signing rights) inside a service machine at a third site, outside A and B. One dongle votes for every key that service handles. The machine never votes: a vote is only the dongle's signature. The machine relays packets and keeps the service's records. Compromised only remotely, it can delay or withhold votes but not make the dongle vote twice in one term (preliminary, not yet measured on the bench). Physical access to the machine counts as an attack on the dongle.

### Leases

Time is cut into lease terms (default 2 epochs). For each term there are three voters: board A, board B and the arbiter. A board signs a block or an attestation **only while it holds two of the three votes** for the term the slot falls in, its own and one more. It checks the other vote itself, against the other voters' keys pinned in it by M-of-N command. The host asks for votes; the board refuses.

- **One vote per term.** Each voter gives at most one holder its vote per term and writes the vote to flash before answering; the term only grows. Two holders in one term would need four votes from three voters.
- **A vote names the holder's device key.** A voter votes only for the device key currently pinned with it, and a board accepts a lease only if both votes name its own device key.
- **No votes in advance.** A voter votes for term *t* only if *t* is at most one term past its trusted "now". No time, no vote.
- **Fence after power-on.** After any power-on, the arbiter and the voting boards do not vote for terms up to the boot term + 1, and do not accept stored lease certificates for them. Every vote record carries its own integrity check, and the fence applies even when the record read at boot is torn, faulted or erased. A vote forgotten through a flash rollback or a power cut during its write therefore cannot make two holders.
- **Start-of-run floor and slot-bound target.** See [slashing-protection.md](slashing-protection.md#cluster-the-start-of-run-floor).

### Failures

- **A site fails:** the other board asks the arbiter for a vote on a term after the failed board's last term plus a margin, then starts a new run. The cost is a few epochs of missed duties, not slashing. The failed board owes nothing to the other.
- **Only the arbiter is down:** signing continues. **Only the link between sites is down:** the active board renews with the arbiter's vote. **Split brain without the arbiter:** both stop at the end of the term.
- **Revoking a board in a pair** (decommissioning, or alongside the exit on theft) is complete only when both the arbiter and the partner have re-pinned and acknowledged it. Each acknowledgement carries the highest term it voted for the revoked device key, and the successor takes only later terms. If either acknowledgement has not arrived within 2 terms of the command's delivery, the validator exits. After a completed revocation a stolen board gets no lease for slots beyond about one more term (~25 minutes at 2-epoch terms), as long as the arbiter and the time quorum are honest (see [Where CLUSTER can fail](#where-cluster-can-fail)).
- **Capacity:** after a site failure each remaining board carries about twice its keys. Whether that fits in the attestation window is what the benchmark decides; if not, duties are missed until the site is back.

### Time

A CLUSTER board needs to know "now" for leases, so it gets signed time on its own challenge:

- It makes a fresh nonce, and **n independent sources** with pinned keys sign the time over that nonce (natively or via Roughtime). It accepts only different pinned sources, only its own nonce, only valid signatures, and needs **q** answers (default n = 4, q = 3, counting one source per operator, not per server).
- It takes the interval the answers bound; a liar can only widen it, and an interval wider than the limit is refused with an alert. Answers that disagree by more than 60 s are refused.
- After that, "now" runs on the board's own counter with a bounded drift and a hardware clock check; a stopped or reset counter means "no time". Time is refreshed at least once per lease term.
- The arbiter dongle gets its own time the same way; the service machine only relays it.
- The host's time is a hint, never trusted time. **The key server and the arbiter are never time sources** for the boards.

SOLO uses none of this.

### The service

- **Heartbeat.** Each board sends the service a heartbeat. At load, a board whose last heartbeat is more than 15 minutes old is put on hold until the operator decides. The service's own downtime does not count, and a service restart does not reset a board's gap.
- **Floors, raise only.** The service keeps, for each key, the floors each board of the pair reached, signed by that board's identity key. At load a board takes the higher of its own floors and the service's. The service cannot invent a board's floors (they are signed) or lower them (only the maximum counts); a compromised service can only cause refusals.
- **End to end.** Board to board and board to service messages travel in a Noise channel between pinned identity keys; hosts and the service machine forward opaque bytes.

### Where CLUSTER can fail

We say this openly:

Here "the arbiter compromised" means a physical attack on the dongle: its chip opened, or its power, clock or flash tampered with by someone at the service machine. A service machine compromised only remotely delays or withholds votes and gives no pair (preliminary, not yet measured on the bench).

- **A slashable pair is possible** if the arbiter is compromised together with one host; if the arbiter is compromised and the link between the sites is cut, even with honest hosts; if the arbiter's vote log is rolled back without the power-on fence; or if q or more time sources lie while one host is compromised.
- A compromised arbiter alone, with the link between sites intact, gives no pair. A compromised host alone, with an honest arbiter, gives no pair.
- Foreign clocking on a stolen board can shift its own "now"; safety then rests on the clocks of the other two voters.
- During long non-finality, the start-of-run floor can block attestations after a takeover. The cost is availability; we do not promise a takeover time during non-finality.

The arbiter stands outside both sites; time sources sit in different failure domains.

## See also

- [Slashing protection](slashing-protection.md): the floors, and why a takeover cannot produce a pair.
- [Key lifecycle](key-lifecycle.md): loading a key and the hand-out rule both modes share.
- [Theft and exit](theft-and-exit.md): what happens to a stolen or doubtful board.
- [Specification](specification.md), §3, §5 and §6.
