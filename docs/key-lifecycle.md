[eth-hw-signer](../README.md) › [Docs](README.md) › Key lifecycle

# Key lifecycle: loading, power loss, tampering

> **Status: design, not yet run on hardware.** Items marked *preliminary* depend on chip behaviour we have read in ST's documentation but not yet measured on a board; they are acceptance tests of the first hardware milestone.

A validator key lives in the board only in RAM, wrapped under a one-time key, and only while the board has a session with its host. Everything that survives a power-off is in flash, and none of it is validator key material. This page follows a key from load to wipe, and shows what a tamper does.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Empty: power-on (the key was imported earlier,<br/>sealed by the board, ciphertext at the key server)
    Empty --> Loaded: key server's challenge answered,<br/>hand-out rule holds, key on the board's list
    Empty --> Empty: refused, so it logs the answer and asks again
    Loaded --> Loaded: one signature (unwrap, sign, re-wrap<br/>under a fresh one-time key, wipe the clear copy)
    Loaded --> Empty: power loss, USB reset or unplug,<br/>session with the host lost
    Loaded --> Retired: key moves (stop flag and floors<br/>in one write, RAM wiped, retirement record)
    Empty --> Retired: key moves (stop flag and floors<br/>in one write, retirement record)
    Empty --> Opened: confirmed tamper or<br/>failed lock check at power-on
    Loaded --> Opened: confirmed tamper
    Retired --> [*]: a retired board never loads a key
    Opened --> [*]: identity key zeroed, never authenticates again<br/>(if the zeroing write fails, stopped until power loss)
```

*"Empty" means the board holds no validator key in RAM; its floors, configuration and key list stay in flash. Specification: FR-27, FR-37, FR-40, FR-55, FR-57, FR-63, FR-96, FR-97, FR-101, FR-104, FR-115.*

## What lives where

| | Survives a power-off? | Where |
|---|---|---|
| Firmware, configuration (pinned keys of the rack host, admins, key server; network; policy) | yes | flash |
| The list of validator public keys this board may load | yes | flash |
| Slashing-protection floors | yes | secure-only flash |
| The device identity key | yes, unless destroyed on tamper | its own secure flash page, sealed under the chip's hardware-unique key |
| Validator key material | **no** | RAM only, sealed, opened for one signature |
| Anything battery-backed | there is no battery | — |

The board has **no battery**. Its battery-backed domain is reset on every power-on, so nothing that security relies on lives there. Between a power-off and the next power-on the board senses nothing, and we do not trust its clock across a power-off.

## Loading a key

On every power-on, and after it loses the session with its host, the board holds no validator key. To get one:

```mermaid
sequenceDiagram
    participant KS as Key server
    participant H as Rack host
    participant B as Board
    KS->>H: challenge
    H->>B: challenge (only relayed)
    B->>H: signed: device X answers challenge Y
    H->>KS: signed answer, from the rack's address
    Note over KS: identity, rack host, address,<br/>holder, no revocation or hold,<br/>heartbeat gap ≤ 15 min (CLUSTER)
    KS->>H: sealed ciphertext
    H->>B: sealed ciphertext
    Note over B: public key on its own list?<br/>then load into protected RAM,<br/>sealed under a one-time key
```

1. The key server sends a challenge; the host only carries it, since the board has no network.
2. The board signs "I am device X, answering challenge Y" with its identity key.
3. The key server hands out the sealed ciphertext only if **all** of these hold (the hand-out rule):
   - the signature checks against the registered device;
   - the board has a session with its pinned rack host, whose key it holds as the board's unlock key;
   - the request comes from the rack's allowed address;
   - the board is a holder of that key in the key server's map;
   - neither the key nor the board is revoked or on hold.

   In CLUSTER only, one more: the board's heartbeat gap at the service is at most 15 minutes (see [modes](modes.md#the-service)).

   Nothing else: in SOLO no heartbeat window on the server's clock; in neither mode an M-of-N approval after a power loss. Each load already proves identity.
4. The board checks that the ciphertext's public key is on its own list in flash. If it isn't, it answers "unknown key" and does not open it.
5. The board opens the key into protected RAM and starts signing.

**A refused load is not an alarm.** A board that is refused (hold, revocation, anything) writes the key server's answer to its log and keeps asking. It has no terminal state and changes nothing in itself because of a refusal. Revocation and hold are what an operator uses on purpose; a board that keeps asking is expected.

The ciphertext is never stored on the host's disk.

## While running

- The key lives in the board only inside an authenticated session with its pinned rack host. If no authenticated message arrives within the session timeout (default: a heartbeat every 10 s, wipe after 20 s on the board's own counter), if the session breaks, or if a handshake starts with any other host key, the board wipes all key material from RAM.
- A USB bus reset, unplugging, suspend or a VBUS drop wipes the keys at once, from the interrupt handler. *Preliminary:* which of these events the chip sees reliably is a bench test.
- A wipe keeps floors, roles and configuration. Every wipe raises an alert.
- **In RAM the key is sealed** and opened only for one signature. *Preliminary:* all secrets in RAM, including the signing library's working memory where the scalar is open during a signature, are placed in the region the chip erases in hardware on a tamper. That they fit there is measured in the first milestone; if they don't, the design changes before anything ships.

## Power loss

After a sudden power loss, the board comes back empty, takes its floors from flash, and asks the key server for its key as above. With no human involved, a board that only lost power is signing again as soon as the chain passes the bound it wrote ahead of itself. See [slashing-protection.md](slashing-protection.md#cost-of-a-power-loss).

## Tampering

**The case holds a tamper sensor potted into the enclosure that is destroyed when the case is opened.** *Preliminary:* on the farm board this is part of our hardware build and an acceptance test; on consumer hardware it would be a board modification.

- **On a confirmed tamper the board revokes itself.** The secure handler overwrites the device identity key with zeros, in place, in a fraction of a millisecond. At the same time the chip erases the protected RAM holding validator keys, in hardware.
- **Zeros are the mark.** An identity key that is zeroed, half-zeroed, or fails its integrity check is read as "opened". On boot the board finishes zeroing it and never authenticates again. There is no separate flag to forge.
- **Nothing goes over the network.** The board simply can no longer answer the key server's challenge, so the key server never hands it anything. There is no "tamper" message, so nothing can be faked and a false tamper cannot be injected from outside. Whether the key server is reachable at that moment does not matter.
- **A case opened while the board is off** is caught at the next power-on: the secure first stage checks the sensor before it touches the identity key.
- Floors, firmware and configuration stay. The board gets a new life only by re-initialisation with a new identity.
- If the flash refuses the zeroing write, the board stays stopped, holding nothing and signing nothing, until it loses power. The operator then revokes it at the key server.

```mermaid
flowchart TD
    S1["Case opened while powered:<br/>the tamper sensor fires"] --> Z
    S1 --> E["The chip erases the protected RAM<br/>holding validator keys, in hardware"]
    S2["Case opened while off:<br/>sensor checked at the next power-on,<br/>before the identity key is touched"] --> Z
    S3["Lock check at power-on fails:<br/>option bytes not as set"] --> Z
    Z["Identity key overwritten with zeros, in place"] --> V{"Zeroing write<br/>took?"}
    V -- yes --> N["The board can no longer answer<br/>the key server's challenge"]
    N --> K["The key server never hands it a key.<br/>No tamper message travels anywhere."]
    V -- no --> H["The board stays stopped,<br/>holding and signing nothing,<br/>until it loses power"]
    N --> O["Operator: this is doubt. Revoke the board<br/>at the key server, exit,<br/>never load the key again"]
    H --> O
```

*Specification: FR-55, FR-80, FR-97, FR-99, FR-100, FR-115. The operator's side is in [theft-and-exit.md](theft-and-exit.md#when-in-doubt-exit).*

**What remains, stated openly:**
- someone who, while the board is off, gets past the sensor without destroying it, or defeats it and restores it before the next power-on. That thief still needs the rack host and its address, and only until the operator revokes;
- a power cut during the fraction of a millisecond the zeroing takes. Our own board holds its supply for at least 1 ms after a power loss to cover this;
- fast voltage or clock glitches. The chip's internal monitors catch some out-of-range conditions; ST does not claim resistance to fast glitches, and we have not tested it.

### Lock check at every power-on

*Preliminary* (read from ST's reference manual RM0456, not yet tested on the chip). Before anything touches the identity key, the secure first stage reads the chip's option bytes: readout protection at level 2, TrustZone on, the boot address locked, and the hardware SRAM erase on reset enabled. Any other value means the protection has been lowered, for example by a flipped bit in the option bytes, so the board zeroes its identity key exactly as on a tamper and stops. The boot pin is disabled, so it cannot redirect the boot. If TrustZone itself was switched off, both non-secure boot addresses point at a small check stub that does the same zeroing and also clears all SRAM. The chip is also set to erase its SRAM in hardware on every reset. That is a layer under the other two, not a replacement: the fault that lowers the protection can clear these settings too, and when the erase finishes relative to a debugger connecting is still to be measured on the bench.

What remains: a fault during the option-byte load that corrupts the readout protection, TrustZone and the boot fields at once bypasses this check (*preliminary*). It leaves readout protection at level 1, not the key: reaching the key still takes a second fault. The price of the reset erase: every system reset, not only a power loss, loses the exact floors in RAM, so the board restarts from its flash bound.

## Revocation and hold

- **Revoking** a board blacklists its identity key at the key server and deletes its ciphertexts. It cannot be undone. Any administrator of the key server can do it alone.
- **Hold** is a reversible refusal to hand out a key: for one board, one key or the whole fleet. It is an ordinary action of the key server's administrator, and lifting it is too.
- Both act **at the next load**: a running board that has kept its power and its session is not stopped by them. That is why a missing board also leads to an exit; see [theft-and-exit.md](theft-and-exit.md).
- Nothing revokes automatically on an alert or a timer, and the host service's account has no right to revoke. The only automatic revocation is the board's own, on tamper or on a failed lock check at power-on.

## See also

- [Theft and exit](theft-and-exit.md): the layers against a stolen board, and exit on doubt.
- [Slashing protection](slashing-protection.md): the floors that stay in flash across a power loss.
- [Architecture](architecture.md): the parts the key passes through.
- [Specification](specification.md), §4 and §7.
