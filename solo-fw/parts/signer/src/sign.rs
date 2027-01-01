//! Steps 7 to 10 of Finish (§7.3): the digits again, the seed, `P`, the chains, the digits from the outgoing
//! `R`, the leaf, the climb, the mask. Finish and `POP` both call this; the proof is verified before it leaves.
use super::*;

/// Step 10 of Finish: `R = R0 + c` mod 2^160, big endian.
pub fn randomizer(r0: &Node, c: u32) -> Node {
    let mut r = *r0;
    let mut carry = u64::from(c);
    for byte in r.iter_mut().rev() {
        let sum = u64::from(*byte) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    r
}

/// Opens leaf `e` at `c` for `m`, after the digits of `R0 + c` were already found to be `digits`. Gives the
/// masked signature, or `SelfCheckFailed` when a check before release (§7.4) fails. The caller records the anomaly.
pub fn open_signature<P: Platform>(
    s: &mut Signer<P>,
    item: &KeyItem,
    e: u32,
    m: &Message,
    r0: &Node,
    c: u32,
    digits: [u8; V],
    leaf: Node,
    path: &[Node; H],
) -> Result<[u8; SIG_LEN], Refusal> {
    let pk = item.pubkey;
    // 7: the digits once more, over the values the caller stored.
    if s.parts.lean.digits_again(&pk, e, m, r0, c) != Some(digits) {
        return Err(Refusal::SelfCheckFailed);
    }
    // 8: the chains, under the seed, once `P` is the seed's.
    let mut values = [[0; N]; V];
    let mut fault = None;
    let (lean, seed_item) = (&s.parts.lean, item);
    unseal(s, seed_item, Secret::Seed, &mut |seed| {
        if lean.param(seed, seed_item.b) != pk.p {
            fault = Some(Refusal::SelfCheckFailed);
            return;
        }
        lean.open(seed, &pk.p, e, &digits, &mut values);
    })?;
    if let Some(refusal) = fault {
        values.fill([0; N]);
        core::hint::black_box(&values);
        return Err(refusal);
    }
    let mut signature = [0u8; SIG_LEN];
    signature[..4].copy_from_slice(&e.to_be_bytes());
    signature[4..N + 4].copy_from_slice(&randomizer(r0, c));
    // 9: the digits a third time, from the `R` that leaves. The chains are completed by these, never by the array they
    // were opened with: were one of its digits lowered since step 7, opening and completion would agree on it.
    let mut r = [0; N];
    r.copy_from_slice(&core::hint::black_box(&signature)[4..N + 4]);
    let sent = s.parts.lean.digits_again(&pk, e, m, &r, 0).filter(|sent| *sent == digits);
    let Some(sent) = sent else {
        values.fill([0; N]);
        core::hint::black_box(&values);
        return Err(Refusal::SelfCheckFailed);
    };
    // The leaf they give must be the request's, and climb to the sealed root; else nothing leaves.
    let computed_leaf = s.parts.lean.leaf(&pk.p, e, &sent, &values);
    let computed = s.parts.lean.climb(&pk.p, e, &computed_leaf, path);
    if computed_leaf != leaf || computed != pk.root {
        values.fill([0; N]);
        core::hint::black_box(&values);
        return Err(Refusal::SelfCheckFailed);
    }
    // 10: `BE32(e) | R | 80 values | 32 path nodes`, masked with the difference of the roots.
    signature[N + 4..N + 4 + V * N].copy_from_slice(values.as_flattened());
    signature[N + 4 + V * N..].copy_from_slice(path.as_flattened());
    s.parts.lean.mask(&computed, &pk.root, &mut signature);
    Ok(signature)
}
