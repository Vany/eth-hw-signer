//! The signer over a RAM store, against testdata.
#[allow(dead_code)]
mod common;

use common::*;
use lean_core::*;
use lean_xmss::internals::key_values;

#[test]
fn the_compiled_key_is_testdata_s() {
    let lines: Vec<&str> = KEY.lines().collect();
    assert_eq!(lines[0], "b 23");
    assert_eq!(lines[1], format!("seed {}", hex(&SEED)));
    assert_eq!(lines[2], format!("pk {}", hex(&PUBLIC_KEY)));
    let (pp, _) = key_values(&SEED, &(0..=(1 << B) - 1));
    assert_eq!(pp, p(), "testdata's P is the seed's");
}

#[test]
fn the_four_vectors_come_out_byte_identical() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 4);
    let mut signer = Signer::new();
    let mut ram = Ram::default();
    let mut out = [0u8; SIG_LEN];
    for v in &vectors {
        assert_eq!(signer.next_leaf(), v.e);
        let (r0, begun) = begin(&mut signer, &mut ram, v).unwrap();
        assert_eq!(begun.total, begun.climb + begun.commit1 + begun.r0 + begun.commit2);
        // The clock's steps grow by one: consecutive values are phases in their order, none left out.
        assert_eq!([begun.commit1, begun.r0, begun.commit2], [1, 2, 3].map(|k| begun.climb + k));
        let c = least_c(v.e, &v.m, &r0);
        assert!(c < C_LIMIT);
        assert_eq!(plus(&r0, c), v.randomizer, "leaf {}", v.e);
        out.fill(0);
        let done = finish(&mut signer, &mut ram, v, c, &mut out).unwrap();
        assert_eq!(out, v.sig, "leaf {}", v.e);
        assert_eq!(
            done.total,
            done.check + done.commit3 + done.recheck + done.starts + done.steps + done.selfcheck
        );
        assert_eq!(
            [done.commit3, done.recheck, done.starts, done.steps, done.selfcheck],
            [1, 2, 3, 4, 5].map(|k| done.check + k)
        );
    }
    assert_eq!(signer.next_leaf(), FIRST_LEAF + 4);
    assert_eq!(ram.commits, 12);
}

#[test]
fn refusals_change_nothing() {
    let vectors = vectors();
    let (v, next) = (&vectors[0], &vectors[1]);
    let leaf = leaf_hash(v);
    let mut signer = Signer::new();
    let mut ram = Ram::default();
    let mut out = [0xA5; SIG_LEN];
    let untouched = out;

    // Finish without a begin.
    assert_eq!(signer.finish(&mut ram, v.e, &v.m, 0, &mut out), Err(Refusal::NoOpenEntry));
    // Not the next leaf; beyond the key's leaves.
    assert_eq!(signer.begin(&mut ram, v.e + 1, &v.m, &leaf, &v.path), Err(Refusal::WrongLeaf));
    assert_eq!(signer.begin(&mut ram, 1 << B, &v.m, &leaf, &v.path), Err(Refusal::WrongLeaf));
    // A wrong path; a wrong leaf hash, by a bit or by being another leaf's.
    let mut path = v.path;
    path[31][19] ^= 1;
    assert_eq!(signer.begin(&mut ram, v.e, &v.m, &leaf, &path), Err(Refusal::WrongPath));
    let mut other_leaf = leaf;
    other_leaf[19] ^= 0x80;
    assert_eq!(signer.begin(&mut ram, v.e, &v.m, &other_leaf, &v.path), Err(Refusal::WrongPath));
    assert_eq!(signer.begin(&mut ram, v.e, &v.m, &leaf_hash(next), &v.path), Err(Refusal::WrongPath));
    // Nothing changed: no commit, the same next leaf.
    assert_eq!(signer.next_leaf(), v.e);
    assert!(ram.store.is_empty());

    let (r0, _) = begin(&mut signer, &mut ram, v).unwrap();
    let c = least_c(v.e, &v.m, &r0);
    let mut other_m = v.m;
    other_m[39] ^= 1;
    assert_eq!(signer.finish(&mut ram, v.e, &other_m, c, &mut out), Err(Refusal::WrongMessage));
    assert_eq!(signer.finish(&mut ram, v.e, &v.m, C_LIMIT, &mut out), Err(Refusal::CounterTooLarge));
    assert_eq!(signer.finish(&mut ram, v.e, &v.m, u32::MAX, &mut out), Err(Refusal::CounterTooLarge));
    let bad = not_a_codeword(v, &r0, c);
    assert_eq!(signer.finish(&mut ram, v.e, &v.m, bad, &mut out), Err(Refusal::NotCodeword));
    // Another leaf has no entry.
    assert_eq!(signer.finish(&mut ram, v.e + 1, &v.m, c, &mut out), Err(Refusal::NoOpenEntry));
    // The entry stayed open: no commit, and the taken leaf is not the next one.
    assert_eq!(ram.commits, 2);
    assert_eq!(signer.next_leaf(), v.e + 1);
    assert_eq!(signer.begin(&mut ram, v.e, &v.m, &leaf, &v.path), Err(Refusal::WrongLeaf));
    assert_eq!(out, untouched);

    // The right one goes through, and gives the vector.
    finish(&mut signer, &mut ram, v, c, &mut out).unwrap();
    assert_eq!(out, v.sig);
    // A second finish is refused, with the same or another counter.
    out.fill(0);
    assert_eq!(signer.finish(&mut ram, v.e, &v.m, c, &mut out), Err(Refusal::NoOpenEntry));
    assert_eq!(signer.finish(&mut ram, v.e, &v.m, c + 1, &mut out), Err(Refusal::NoOpenEntry));
    assert_eq!(ram.commits, 3);
    assert_eq!(out, [0; SIG_LEN]);
    // The next leaf signs next.
    let (r0, _) = begin(&mut signer, &mut ram, next).unwrap();
    finish(&mut signer, &mut ram, next, least_c(next.e, &next.m, &r0), &mut out).unwrap();
    assert_eq!(out, next.sig);
}

#[test]
fn an_abandoned_leaf_is_burnt() {
    // The host finds no `c` for the first leaf and moves on: the first begin is never finished.
    let vectors = vectors();
    let (v, next) = (&vectors[0], &vectors[1]);
    let mut signer = Signer::new();
    let mut ram = Ram::default();
    let mut out = [0; SIG_LEN];
    begin(&mut signer, &mut ram, v).unwrap();
    let (r0, _) = begin(&mut signer, &mut ram, next).unwrap();
    assert_eq!(signer.next_leaf(), next.e + 1);
    assert_eq!(signer.finish(&mut ram, v.e, &v.m, 0, &mut out), Err(Refusal::NoOpenEntry));
    finish(&mut signer, &mut ram, next, least_c(next.e, &next.m, &r0), &mut out).unwrap();
    assert_eq!(out, next.sig);
    assert_eq!(ram.commits, 5);
}

#[test]
fn a_broken_commit_releases_nothing() {
    let vectors = vectors();
    let (v, next) = (&vectors[0], &vectors[1]);
    for (at, fault) in [
        (0, Fault::Fail),
        (1, Fault::Fail),
        (2, Fault::Fail),
        (0, Fault::Corrupt),
        (1, Fault::Corrupt),
        (2, Fault::Corrupt),
    ] {
        let mut signer = Signer::new();
        let mut ram = Ram::breaking(at, fault);
        let mut out = [0x5A; SIG_LEN];
        let untouched = out;
        let mut c = 0;
        if at == 2 {
            // Commit #3 is finish's: begin goes through, up to then.
            let (r0, _) = begin(&mut signer, &mut ram, v).unwrap();
            c = least_c(v.e, &v.m, &r0);
            assert_eq!(finish(&mut signer, &mut ram, v, c, &mut out), Err(Refusal::CommitFailed));
        } else {
            assert_eq!(begin(&mut signer, &mut ram, v), Err(Refusal::CommitFailed), "{fault:?} at {at}");
        }
        assert_eq!(out, untouched);
        let released = if at == 2 {
            vec![Event::Commit, Event::Commit, Event::R0, Event::Commit]
        } else {
            vec![Event::Commit; at + 1]
        };
        assert_eq!(ram.events, released, "{fault:?} at {at}: nothing released");
        // The entry can never be finished.
        assert_eq!(signer.finish(&mut ram, v.e, &v.m, c, &mut out), Err(Refusal::NoOpenEntry));
        assert_eq!(out, untouched);
        // The leaf is taken; the next one signs.
        assert_eq!(signer.next_leaf(), v.e + 1);
        ram.broken = None;
        let (r0, _) = begin(&mut signer, &mut ram, next).unwrap();
        finish(&mut signer, &mut ram, next, least_c(next.e, &next.m, &r0), &mut out).unwrap();
        assert_eq!(out, next.sig, "{fault:?} at {at}");
    }
}

#[test]
fn the_record_is_in_the_store_before_anything_is_released() {
    // The layout: e at 0, M at 4, R0 at 44, the state at 64, c at 65, the sequence number at 69, zero from 73.
    let v = &vectors()[0];
    let mut signer = Signer::new();
    let mut ram = Ram::default();
    let (r0, _) = begin(&mut signer, &mut ram, v).unwrap();
    // Commit #1 without R0, commit #2 with it, then R0.
    assert_eq!(ram.events, [Event::Commit, Event::Commit, Event::R0]);
    let [first, second, ..] = ram.store.as_slice() else {
        panic!("two records");
    };
    let (first, second) = (*first, *second);
    assert_eq!(first[..4], v.e.to_be_bytes());
    assert_eq!(&first[4..44], &v.m);
    assert_eq!(&first[44..64], &[0; 20]);
    assert_eq!(first[64], 1);
    assert_eq!(&first[65..69], &[0; 4]);
    assert_eq!(&first[69..73], &1u32.to_be_bytes());
    assert!(first[73..].iter().all(|&b| b == 0));
    assert_eq!(second[..44], first[..44]);
    assert_eq!(&second[44..64], &r0);
    assert_eq!(second[64], 2);
    assert_eq!(&second[69..73], &2u32.to_be_bytes());
    // Commit #3 with c, then the signature.
    let c = least_c(v.e, &v.m, &r0);
    let mut out = [0; SIG_LEN];
    finish(&mut signer, &mut ram, v, c, &mut out).unwrap();
    assert_eq!(ram.events, [Event::Commit, Event::Commit, Event::R0, Event::Commit, Event::Signature]);
    let third = &ram.store[2];
    assert_eq!(third[..64], second[..64]);
    assert_eq!(third[64], 3);
    assert_eq!(&third[65..69], &c.to_be_bytes());
    assert_eq!(&third[69..73], &3u32.to_be_bytes());
    assert!(third[73..].iter().all(|&b| b == 0));
    assert_eq!(out, v.sig);
}
