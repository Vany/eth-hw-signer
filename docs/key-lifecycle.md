# Key lifecycle: loading, power loss, tampering

Status: design, not yet run on hardware. Items marked *preliminary* depend on chip behaviour we have read in ST's documentation but not yet measured on a board; they are acceptance tests of the first hardware milestone.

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

1. The key server sends a challenge; the host only carries it, since the board has no network.
2. The board signs "I am device X, answering challenge Y" with its identity key.
3. The key server hands out the sealed ciphertext only if **all** of these hold:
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

- **On a detected tamper the board revokes itself.** The secure handler overwrites the device identity key with zeros, in place, in a fraction of a millisecond. At the same time the chip erases the protected RAM holding validator keys, in hardware.
- **Zeros are the mark.** An identity key that is zeroed, half-zeroed, or fails its integrity check is read as "opened". On boot the board finishes zeroing it and never authenticates again. There is no separate flag to forge.
- **Nothing goes over the network.** The board simply can no longer answer the key server's challenge, so the key server never hands it anything. There is no "tamper" message, so nothing can be faked and a false tamper cannot be injected from outside. Whether the key server is reachable at that moment does not matter.
- **A case opened while the board is off** is caught at the next power-on: the secure first stage checks the sensor before it touches the identity key.
- Floors, firmware and configuration stay. The board gets a new life only by re-initialisation with a new identity.
- If the flash refuses the zeroing write, the board stays stopped, holding nothing and signing nothing, until it loses power.

**What remains, stated openly:**
- someone who, while the board is off, gets past the sensor without destroying it, or defeats it and restores it before the next power-on. That thief still needs the rack host and its address, and only until the operator revokes;
- a power cut during the fraction of a millisecond the zeroing takes. Our own board holds its supply for at least 1 ms after a power loss to cover this;
- fast voltage or clock glitches. The chip's internal monitors catch some out-of-range conditions; ST does not claim resistance to fast glitches, and we have not tested it.

## Revocation and hold

- **Revoking** a board blacklists its identity key at the key server and deletes its ciphertexts. It cannot be undone. Any administrator of the key server can do it alone.
- **Hold** is a reversible refusal to hand out a key: for one board, one key or the whole fleet. It is an ordinary action of the key server's administrator, and lifting it is too.
- Both act **at the next load**: a running board that has kept its power and its session is not stopped by them. That is why a missing board also leads to an exit; see [theft-and-exit.md](theft-and-exit.md).
- Nothing revokes automatically on an alert or a timer, and the host service's account has no right to revoke. The only automatic revocation is the board's own, on tamper.
