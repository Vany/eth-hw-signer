[eth-hw-signer](../README.md) › [Docs](README.md) › Architecture

# Architecture

> **Status: design.** The host service and the signing core exist; the board firmware does not yet. Everything here describes the specification that the first hardware milestone is accepted against.

The board makes every decision that matters. Beside it, only the admin keys are trusted, and in CLUSTER the arbiter dongle and a quorum of time sources (see the table). The host, USB, the network and the key server are treated as hostile transport: they can deny service, but cannot get a key or a slashable signature. What a compromised host can still do is in the [threat model](threat-model.md). This page names the parts, follows one signature through them, and lists the commands and messages a board accepts and produces.

## Components

```mermaid
flowchart LR
    subgraph RACK["Operator's rack"]
        VC["Validator client"] -- "remote-signing API" --> HS["Host service<br/>queue · second-line EIP-3076 database<br/>(not trusted for safety)"]
        HS -- "encrypted, authenticated USB channel<br/>to the pinned rack host's key" --> B["Board<br/>parses · computes the root · floors · signs<br/>(trusted for safety)"]
    end
    KS[("Key server<br/>ciphertexts only")] -. "sealed key, at boot or after<br/>a lost session, relayed by the host" .-> HS
    ADM["Admin tool, offline<br/>admin keys in hardware tokens"] -. "signed admin commands,<br/>passed on by the host" .-> HS
    B -. "signed status,<br/>on the watcher's nonce" .-> W["Watcher<br/>(second machine, own node)"]
    subgraph CL["CLUSTER only"]
        ARB["Arbiter dongle<br/>(service machine, third site)"]
        TS["Time sources<br/>(independent networks)"]
    end
    B <-. "votes, end to end<br/>(with the arbiter and the partner board)" .-> ARB
    TS -. "signed time on the board's own challenge" .-> B
```

*Dashed lines carry signed or sealed data. The board checks commands, votes and time against keys pinned in it, and opens a sealed key only with its own chip-bound key and only if the key is on its list. Hosts relay. The CLUSTER service's heartbeat and floors are in [modes.md](modes.md#the-service). Specification: FR-1, FR-6, FR-7, FR-11, FR-14, FR-55, FR-64, FR-72, FR-76, FR-96.*

| Component | Where | Trusted for safety? | What it does |
|---|---|---|---|
| **Board** | a locked STM32U5 board in the operator's rack, on a USB hub | **yes, the only thing that is** | parses each request, computes the signing root, applies the slashing-protection floors, holds the validator key only in RAM and only while it signs, signs with BLS |
| **Host service** | the rack host, next to the validator client | no | the remote-signing API for validator clients, a queue, the second-line EIP-3076 database, forwarding of commands and alerts |
| **Key server** | operator's secret store (HashiCorp Vault) | no (it holds only ciphertext) | the map "key → holder board" and the sealed ciphertexts; it is asked only when a board boots |
| **Admin tool** | offline | the admin keys are | import, M-of-N admin commands, the device registry; admin keys live in hardware tokens |
| **Watcher** | a second machine | no | alerts that do not depend on the host: compares the board's signed status with the chain from its own node |
| **CLUSTER only: arbiter** | a service machine at a third site, outside both sites | the dongle is, for liveness and, with a host, for safety (see [modes](modes.md)); the machine only relays | a locked dongle of the same kind as the boards that holds no validator keys and only votes for leases; the service also checks heartbeats and keeps raise-only floors |
| **CLUSTER only: time sources** | independent networks | a quorum of them is | signed time on the board's own challenge |

The host, USB, the network and the key server are hostile transport. What they can do to us is stop signing. Every decision that matters is made inside the board, against keys pinned in it: the rack host's key, the admin keys, the key server's key, and in CLUSTER the other voters' keys and the time sources' keys.

## The signing path

```mermaid
sequenceDiagram
    participant VC as Validator client
    participant HS as Host service
    participant B as Board
    VC->>HS: typed sign request (remote-signing API)
    Note over HS: own EIP-3076 check,<br/>request recorded
    HS->>B: request, over the encrypted USB channel
    Note over B: parse, compute the signing root,<br/>domain list, floors and limits,<br/>lease and time (CLUSTER), policy, filter
    Note over B: record the floors (flash bound first,<br/>if reached), then unwrap the key,<br/>sign, re-wrap, wipe
    B->>HS: signature
    HS->>VC: signature
```

1. A stock validator client sends a typed request to the host service (remote-signing API v1.4, Web3Signer-compatible).
2. The host service checks its own EIP-3076 database, records the request, and forwards it to the board that holds the key over an encrypted, authenticated USB channel.
3. The board parses the message, picks the SSZ schema by fork, and computes the domain and the signing root itself from the fork schedule and genesis root it stores. It never signs a bare root.
4. The board checks its floors for that key and, if the request passes, writes the new floors before it releases the signature. In CLUSTER it also checks that it holds a lease for the slot's term.
5. The board decrypts the key for this one signature, signs, and wipes the decrypted copy.

A repeated identical request returns the same signature. A different request for the same slot or target is refused for good.

## Key lifecycle at a glance

- **Import.** A key is imported once, by an M-of-N admin command. The board seals it under a key derived from the chip's hardware-unique key and returns only ciphertext; there is no export command. The ciphertext goes to the key server. The board keeps the list of public keys it may load in flash.
- **Boot.** On every power-on, and after a lost session, the board is empty. It proves its identity to the key server and receives its ciphertext if the conditions in [key-lifecycle.md](key-lifecycle.md#loading-a-key) hold.
- **Running.** The key lives only in RAM, sealed, and only while the board has an authenticated session with its pinned rack host. A lost session, a USB reset, unplugging or a power loss wipes it.
- **Moving a key** to another board needs a retirement record signed by the old board, or the validator exits. See [modes.md](modes.md#moving-a-key-to-another-board).
- **Deleting, revoking, holding.** Deleting a key from a board is one admin key, no delay. Revoking a board and putting a key or board on hold are actions of the key server's administrator.
- **Exit.** A pre-signed voluntary exit exists for every key before its first duty. See [theft-and-exit.md](theft-and-exit.md).

## Admin commands

There are no buttons and no screen. A board changes what it may do only through commands signed by admin keys:

- **Widening** operations need M of N admin signatures (default 2 of 3) and a delay the board counts itself; the delay survives a reboot. They are: loading a key onto a board the first time, moving a key to another board, changing the policy or the fee recipient, re-pinning the rack host, changing the admin set, updating the firmware, and in CLUSTER re-pinning a voter.
- **Narrowing** operations (freeze, delete a key) need one admin key and no delay; any host may deliver them.
- **Signing filter.** Beyond the fixed policy, an operator may set a small filter program (classic BPF) at initialisation. It can only refuse more; a broken program or a fault means refusal, never a signature the core alone would refuse.
- Any single admin key can cancel a pending widening command. The watcher sees a pending command before it runs.
- Commands are bound to the device and the network, carry a strictly increasing counter, and name the generation of the admin set, so a captured command cannot be replayed.
- **Signature schemes.** Admin keys and the recovery key are Ed25519 (RFC 8032), because the hardware tokens they live in sign Ed25519 and P-256, not BLS12-381; P-256 is not in v1. An M-of-N command carries a list of distinct signatures (at most 8), each checked on its own, and the board only verifies them. The board's identity key is one BLS12-381 key; it also signs CLUSTER votes and time messages. Every message it signs starts with its own purpose label, and no label is a prefix of another.

## The board talks only in a closed list

With its identity key, a board signs only these messages, each with its own purpose label: the answer to the key server's boot challenge, the load acknowledgement, the retirement record, the status for the watcher, the self-attestation token, and in CLUSTER the lease vote and the revocation acknowledgement. Never arbitrary bytes from the host.

## Protocol

USB CDC-ACM; on top of it, a Noise channel between pinned keys, carrying SSZ-framed messages. In both modes, messages between boards and between a board and the service use the same kind of channel end to end, between pinned identity keys; hosts forward opaque bytes. Signed votes, records and commands stay signed inside the channel: the channel adds privacy and shuts out a stranger, it is not the proof. Versions are "major.minor"; an unknown major version is refused. Refusal codes are stable. Signature-scheme identifiers are carried in frames, key records, the sealed format and commands, so a post-quantum scheme can be added later without changing the frame format.

## Self-attestation

On a request with a nonce, a board returns a signed token (COSE_Sign1, an EAT) under its identity key: the nonce, the board id, a hash of its identity public key, hashes of its firmware images and release, the readout-protection level and secure-boot state, the mode, and a hash of its pinned configuration, filter included. The token is not required to load a key. A verifier tool, a registry extract signed with admin keys and reproducible-build hashes let anyone check it.

This is self-attestation: the firmware reports on itself, with no chip-vendor root behind it. It rests on our key ceremony and reproducible builds. It is **not** a hardware root of trust like a TEE: a release signed with our key could lie, and an identity key extracted physically could forge tokens.

## See also

- [Key lifecycle](key-lifecycle.md): where each secret lives, loading a key, tampering.
- [Modes](modes.md): SOLO and CLUSTER, leases, the arbiter and time.
- [Slashing protection](slashing-protection.md): the floors the board checks on every signature.
- [Specification](specification.md), §1, §4, §8 and §9.
