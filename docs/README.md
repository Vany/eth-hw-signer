[eth-hw-signer](../README.md) › Docs

# Documentation

> **Status: design.** The host service and the signing core exist; the board firmware does not yet. These pages explain the [specification](specification.md), which is the normative text: where a page and the specification differ, the specification wins.

Start with the overview pages, then read the specification for the exact requirements. Every explanatory page has the same shape: a status line, a short introduction, the sections, and a "See also" list at the end. The specification keeps its own structure.

## Reading order

```mermaid
flowchart LR
    R["README<br/>what and why"] --> A["Architecture<br/>parts and the signing path"]
    A --> M["Modes<br/>SOLO and CLUSTER"]
    A --> K["Key lifecycle<br/>loading, power loss, tampering"]
    M --> S["Slashing protection<br/>floors and bounds"]
    K --> T["Theft and exit<br/>layers and doubt"]
    S --> TM["Threat model<br/>what we promise"]
    T --> TM
    TM --> SP["Specification<br/>(normative)"]
```

## Pages

| Page | What it covers |
|---|---|
| [Architecture](architecture.md) | Components and what each is trusted for, the signing path, admin commands, the device protocol, self-attestation |
| [Modes](modes.md) | SOLO and CLUSTER side by side; moving a key; leases, the arbiter, time, the service; where CLUSTER can fail |
| [Key lifecycle](key-lifecycle.md) | Where each secret lives, loading a key, power loss, tampering, the lock check at power-on, revocation and hold |
| [Slashing protection](slashing-protection.md) | Floors in the board, the bound written ahead, the far future, the start-of-run floor, the host's second line |
| [Theft and exit](theft-and-exit.md) | Layers against a stolen board, exit on doubt, a young validator, the site condition, a board carried off powered down |
| [Threat model](threat-model.md) | What we promise and what we don't, attacker by attacker |
| [Specification](specification.md) | Every requirement (FR, NFR), the accepted limits (L), acceptance and open questions |

## Words used throughout

| Term | Meaning |
|---|---|
| **Board** | The locked STM32U5 board that holds validator keys and makes every signing decision. |
| **Host** | The rack machine running the validator client and the host service. Never trusted for safety. |
| **Floors** | Per key, the slot, source and target limits a new signature must clear. They only move forward. |
| **Identity key** | The board's own BLS key, kept in its own flash page. It answers the key server's challenge and signs the board's records and votes. |
| **Key server** | Stores the ciphertexts the boards sealed, and hands one out at boot and after a lost session, under the hand-out rule. |
| **Retirement record** | The old board's signed record of its exact floors when a key moves to another board. |
| **Lease** (CLUSTER) | Two of three votes for a term; a board signs blocks and attestations only while it holds one. |
| **Arbiter** (CLUSTER) | A locked dongle in a service machine at a third site; the third voter. It holds no validator keys. |

## See also

- [README](../README.md): the project at a glance, status and limits.
- [Specification](specification.md): the normative text, with its own map of where each part is explained.
