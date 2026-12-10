# M0 report: BLS signing on STM32U585 (ТЗ §9 M0 п.1)
Date: … · Firmware: commit <sha> · built with U585_HSE_HZ=… · probe-rs <version> / dfu-util <version>

## Boards
| # | Marking | HSE crystal | LSE present | DBGMCU_IDCODE | DEV_ID | REV_ID (letter) | PSA-cert silicon (W/X)? | §3.2 composition OK? |
|---|---|---|---|---|---|---|---|---|
| 1 | | | | | | | | |
| 2 | | | | | | | | |

## Per-operation timing (SYSCLK as printed; n = 9 sign vectors)
| Board | Op | min cycles | median cycles | max cycles | median µs |
|---|---|---|---|---|---|
| 1 | hash_to_G2 (POP DST) | | | | |
| 1 | scalar mult (sk · H(m)) | | | | |
| 1 | full sign (signer-core) | | | | |

## Correctness and resources
| Board | sign vectors matched | hash_to_G2 vectors matched | zero key refused | stack high-water (B) | heap peak (B) | flash image (B) / 2 MB | RAM static (B) / 768 KB (SRAM1–3, the linked region; chip total 786 KB incl. SRAM4 16 KB + 2 KB backup, ds-u585) |
|---|---|---|---|---|---|---|---|
| 1 | /9 | /4 | | | | | |

## Capacity (from median full-sign time t_s)
Duty model below. State any change.
- **Window W.** An attestation is due 3 s after the slot starts under Gloas, 4 s before Gloas. Take W = 2 s after the block as the signing window.
- **Per attester, per epoch, inside W (worst case):** one attestation and one aggregation selection proof. Both are counted inside W, because some clients may sign the proof ahead of time, but that is unverified.
- **Attesters per slot are not even.** On a board with n validators, the count in one slot is about Poisson with mean n/32. Size on the 1e-3 quantile k(n), the smallest k with P(X > k) < 1e-3: k(100) = 10, k(200) = 15, k(400) = 25. An overloaded slot means late or missed attestations, not slashing.
- **Extra terms, rare per validator but listed:**
  - AggregateAndProof when selected. Due at 6 s (AGGREGATE_DUE_BPS_GLOAS 5000).
  - Sync-committee members. 512 validators at a time network-wide. Each member signs every slot: a sync message due at 3 s, plus about 2 selection proofs.
  - Gloas PTC payload attestations. 512 per slot (PTC_SIZE), due at 9 s.
- The board does nothing else while signing.

Results:
- Signatures per second per board: 1 / t_s = …
- Signatures that fit in W: W / t_s = …
- Max validators per board n_max: the largest n with 2 · k(n) + 3 · s ≤ W / t_s, where s is the number of sync-committee members held (worst case s = 1; s = 0 is the typical slot) = …
- Board count for ~1 000 validators: …. With a whole site lost, the remaining boards must carry the load. Hot reserve target is ~200 keys per board after site loss ⇒ k(200) = 15 ⇒ need t_s ≤ W / (2 · 15 + 3) = 2 s / 33 ≈ 60.6 ms with one sync-committee member on the board (s = 1), or 2 s / 30 ≈ 66.7 ms with none (s = 0). Measured: …

## Notes
- QEMU (mps2-an505) runs of the same code prove function and vector match only, not timing.
- Raw outputs: one file per board, attached (shared/…).
