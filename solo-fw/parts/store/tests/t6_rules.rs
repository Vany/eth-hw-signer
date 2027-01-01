//! The rules. Monotone fields, arrivals, a blob too long, 20 keys with the longest blob, `fee` and `fee_at`.
// Each test file uses a part of the shared world.
#[allow(dead_code)]
mod common;
use common::fmt;
use common::*;

fn provisioned() -> (Rc<RefCell<World>>, Solo) {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    s.commit_new_key(0, &item(1), &record(1 << 20, 0), 0).unwrap();
    (w, s)
}

#[test]
fn monotone_fields_never_fall() {
    let (w, s) = provisioned();
    let mut s = s;
    let up = s.commit_key(0, &record(1 << 20, 5)).unwrap();
    assert_eq!(up, record(1 << 20, 5));
    let down = record(1 << 20, 2);
    let kept = s.commit_key(0, &down).unwrap();
    assert_eq!(kept, record(1 << 20, 5));
    // Every monotone field on its own.
    let mut one = record(1 << 20, 5);
    one.marks.att_source_min -= 1;
    assert_eq!(s.commit_key(0, &one).unwrap(), record(1 << 20, 5));
    let mut one = record(1 << 20, 5);
    one.anomaly_base = 0;
    assert_eq!(s.commit_key(0, &one).unwrap(), record(1 << 20, 5));
    drop(s.into_parts());
    assert_eq!(restart(&w, 2).key(0), Some(&record(1 << 20, 5)));
}

#[test]
fn arrivals_are_refused_by_their_rules() {
    let (w, s) = provisioned();
    let mut s = s;
    let lo = 1 << 20;
    // The same pubkey twice.
    assert_eq!(s.commit_new_key(1, &item(1), &record(lo, 0), 0), Err(CommitError::Value));
    // A full slot.
    assert_eq!(s.commit_new_key(0, &item(2), &record(lo, 0), 0), Err(CommitError::Value));
    // Outside the slots.
    assert_eq!(s.commit_new_key(K_MAX as u8, &item(3), &record(lo, 0), 0), Err(CommitError::Value));
    // A record passed in with phase Retired or FrozenDamage.
    let mut retired = record(lo, 0);
    retired.phase = Phase::Retired;
    assert_eq!(s.commit_new_key(2, &item(3), &retired, 0), Err(CommitError::Value));
    retired.phase = Phase::FrozenDamage;
    assert_eq!(s.commit_new_key(2, &item(3), &retired, 0), Err(CommitError::Value));
    assert_eq!(s.commit_key(0, &retired), Err(CommitError::Value));
    // A blob one byte too long.
    assert_eq!(s.provision(&identity(2), &blob(IDENTITY_BLOB_MAX + 1), &board()), Err(CommitError::State(BoardState::Ready)));
    // A damaged slot.
    drop(s.into_parts());
    let key_at = { let w = w.borrow(); let (heads, _, _, _) = fmt::read_manifest(&w, w.regs[1] as usize - 1).unwrap(); heads[0].2 as usize };
    w.borrow_mut().damage(key_at);
    let mut s = restart(&w, 2);
    assert_eq!(s.key(0).map(|k| k.phase), Some(Phase::FrozenDamage));
    assert_eq!(s.commit_new_key(0, &item(2), &record(lo, 0), 0), Err(CommitError::Value));
    assert_eq!(s.commit_key(0, &record(lo, 1)), Err(CommitError::Value));
    assert_eq!(s.commit_start(0, &KeyRecord::new(0), 0), Err(CommitError::Value));
    drop(s.into_parts());
    w.borrow_mut().unreadable.iter_mut().for_each(|u| *u = false);
    // The blob too long, on a board that awaits provisioning.
    let mut s = restart(&w, 2);
    s.wipe(&[7; 32]).unwrap();
    assert_eq!(s.provision(&identity(2), &blob(IDENTITY_BLOB_MAX + 1), &board()), Err(CommitError::Value));
    assert_eq!(s.provision(&identity(2), &blob(IDENTITY_BLOB_MAX), &board()), Ok(()));
}

/// 64 tombstones: an arrival is refused; the released public key itself too.
#[test]
fn sixty_four_tombstones() {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    for i in 0..64u8 {
        let slot = i % 20;
        s.commit_new_key(slot, &item(i + 1), &record(1 << 20, 0), 0).unwrap();
        assert_eq!(s.release(&pubkey_hash(&item(i + 1).pubkey)), Ok(()));
    }
    assert_eq!(s.board().unwrap().tombstones.iter().flatten().count(), 64);
    assert_eq!(s.commit_new_key(0, &item(100), &record(1 << 20, 0), 0), Err(CommitError::Value));
    assert_eq!(s.commit_new_key(0, &item(1), &record(1 << 20, 0), 0), Err(CommitError::Value), "a released key is still refused");
    assert_eq!(s.key(0), None);
}

#[test]
fn twenty_keys_with_full_tombstones_and_the_longest_blob() {
    let w = world();
    let mut s = restart(&w, 2);
    assert_eq!(s.provision(&identity(1), &blob(IDENTITY_BLOB_MAX), &board()), Ok(()));
    for k in 0..20u8 {
        assert_eq!(s.commit_new_key(k, &item(k + 1), &record(1 << 20, 0), u64::from(k)), Ok(()));
    }
    for k in 0..20u8 {
        assert_eq!(s.commit_key(k, &record(1 << 20, k as u32 + 1)), Ok(record(1 << 20, k as u32 + 1)));
    }
    // The heads fit twice into a segment.
    let (mut heads_words, manifest_words) = {
        let w = w.borrow();
        let (heads, _, _, _) = fmt::read_manifest(&w, w.regs[1] as usize - 1).unwrap();
        (heads.iter().map(|(_, _, a, _)| fmt::header(&w, usize::from(*a)).unwrap().2 + 2).sum::<usize>(), fmt::header(&w, w.regs[1] as usize - 1).unwrap().2 + 2)
    };
    heads_words += manifest_words;
    // 20 keys × (27 body words + 2) + 20 items × (21 + 2) + board 382 + identity 775 + manifest 24 = 2221.
    // Was 980 + 382 + 775 + 24 = 2161 with 24-word key bodies; each key grew by 3 words.
    assert_eq!(heads_words, 1040 + 382 + 775 + 24);
    assert!(2 * heads_words <= 8192);
    // The ceilings stay: a board commit that would lower them is `Value`.
    assert_eq!(s.commit_board(&board()), Err(CommitError::Value));
    let mut same = board();
    same.ceilings = s.board().unwrap().ceilings;
    let seg = w.borrow().regs[1] / 8192;
    while w.borrow().regs[1] / 8192 == seg {
        s.commit_board(&same).unwrap();
    }
    drop(s.into_parts());
    let s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(s.board().unwrap().tombstones.iter().flatten().count(), 20);
    for k in 0..20u8 {
        assert_eq!(s.key(k), Some(&record(1 << 20, k as u32 + 1)));
        assert_eq!(s.item(k), Some(&item(k + 1)));
        assert_eq!(s.board().unwrap().ceilings[usize::from(k)], u64::from(k));
    }
    let mut out = [0u8; IDENTITY_BLOB_MAX];
    assert_eq!(s.identity_blob(&mut out), Some(IDENTITY_BLOB_MAX));
    assert_eq!(&out[..], &blob(IDENTITY_BLOB_MAX)[..]);
}

/// `fee` and `fee_at`: a lower `fee_at`, and another `fee` at the same `fee_at`, are `Value`; a higher one passes.
#[test]
fn fee_rules() {
    let (w, s) = provisioned();
    let mut s = s;
    let lo = 1 << 20;
    let mut fee = record(lo, 1);
    fee.fee = Some([9; 20]);
    fee.fee_at = 100;
    assert_eq!(s.commit_key(0, &fee), Ok(fee));
    let mut lower = record(lo, 2);
    lower.fee = Some([9; 20]);
    lower.fee_at = 99;
    assert_eq!(s.commit_key(0, &lower), Err(CommitError::Value));
    let mut other = record(lo, 2);
    other.fee = Some([8; 20]);
    other.fee_at = 100;
    assert_eq!(s.commit_key(0, &other), Err(CommitError::Value));
    let mut same = record(lo, 2);
    same.fee = Some([9; 20]);
    same.fee_at = 100;
    assert_eq!(s.commit_key(0, &same), Ok(same));
    other.fee_at = 101;
    assert_eq!(s.commit_key(0, &other), Ok(other));
    let mut none = record(lo, 3);
    none.fee = None;
    none.fee_at = 102;
    assert_eq!(s.commit_key(0, &none), Ok(none));
    // In `commit_start` too.
    s.commit_new_key(1, &item(2), &cold(lo), 0).unwrap();
    let mut cold_fee = cold(lo);
    cold_fee.fee = Some([7; 20]);
    cold_fee.fee_at = 50;
    assert_eq!(s.commit_key(1, &cold_fee), Ok(cold_fee));
    let mut start = KeyRecord::new(0);
    start.fee = Some([6; 20]);
    start.fee_at = 50;
    assert_eq!(s.commit_start(1, &start, 0), Err(CommitError::Value));
    start.fee_at = 49;
    assert_eq!(s.commit_start(1, &start, 0), Err(CommitError::Value), "a lower fee_at in commit_start");
    drop(s.into_parts());
    // Both come back after a restart and a compaction.
    let mut s = restart(&w, 2);
    assert_eq!(s.key(0).map(|k| (k.fee, k.fee_at)), Some((None, 102)));
    while w.borrow().regs[1] / 8192 == 0 {
        s.commit_board(&board()).unwrap();
    }
    drop(s.into_parts());
    let s = restart(&w, 2);
    assert_eq!(s.key(0).map(|k| (k.fee, k.fee_at)), Some((None, 102)));
}

/// `commit_key` neither enters nor leaves `Cold`, through `FrozenAnomaly` either.
#[test]
fn commit_key_neither_enters_nor_leaves_cold() {
    let (_w, s) = provisioned();
    let mut s = s;
    let lo = 1 << 20;
    s.commit_new_key(1, &item(2), &cold(lo), 0).unwrap();
    let mut anomaly = record(lo, 1);
    anomaly.phase = Phase::FrozenAnomaly;
    assert_eq!(s.commit_key(1, &anomaly), Err(CommitError::Value), "leaves Cold through FrozenAnomaly");
    let mut cold_rec = cold(lo);
    cold_rec.next_leaf = lo + 1;
    assert_eq!(s.commit_key(1, &cold_rec), Ok(cold_rec));
    assert_eq!(s.commit_key(0, &cold(lo)), Err(CommitError::Value), "enters Cold");
    assert_eq!(s.commit_key(0, &anomaly), Ok(anomaly), "Active to FrozenAnomaly is the signer's");
    // Every other pair of phases is `Value` for `commit_start`.
    let mut start = KeyRecord::new(0);
    for phase in [Phase::Cold, Phase::FrozenAnomaly, Phase::FrozenDamage, Phase::Retired] {
        start.phase = phase;
        assert_eq!(s.commit_start(1, &start, 0), Err(CommitError::Value));
    }
    assert_eq!(s.commit_start(0, &KeyRecord::new(0), 0), Err(CommitError::Value), "stored FrozenAnomaly");
}

/// A caller that passes `Active` with a stale anomaly count does not lift a stored freeze: `Value`, nothing written.
#[test]
fn a_stale_active_copy_does_not_lift_a_stored_freeze() {
    let (w, s) = provisioned();
    let mut s = s;
    let lo = 1 << 20;
    let mut frozen = record(lo, 0);
    frozen.phase = Phase::FrozenAnomaly;
    frozen.anomalies = 4;
    frozen.anomaly_base = 0;
    assert_eq!(s.commit_key(0, &frozen), Ok(frozen));
    let before = (w.borrow().non_blank(), w.borrow().regs, w.borrow().counter);
    let mut stale = record(lo, 0);
    stale.phase = Phase::Active;
    stale.anomalies = 0;
    stale.anomaly_base = 0;
    assert_eq!(s.commit_key(0, &stale), Err(CommitError::Value));
    assert_eq!((w.borrow().non_blank(), w.borrow().regs, w.borrow().counter), before, "no word, register or counter");
    assert_eq!(s.key(0).map(|k| (k.phase, k.anomalies, k.anomaly_base)), Some((Phase::FrozenAnomaly, 4, 0)));
}

/// A start of a cold copy at `F − 1` stays `Active`; at `F` the start succeeds and the key comes back frozen.
#[test]
fn a_start_at_f_minus_one_stays_active_and_at_f_comes_back_frozen() {
    for (past, phase) in [(F - 1, Phase::Active), (F, Phase::FrozenAnomaly)] {
        let w = world();
        let mut s = restart(&w, 2);
        s.provision(&identity(1), &blob(100), &board()).unwrap();
        s.commit_new_key(0, &item(1), &cold(0), 0).unwrap();
        let mut copy = cold(0);
        copy.anomalies = past;
        copy.anomaly_base = 0;
        s.commit_key(0, &copy).unwrap();
        let started = s.commit_start(0, &KeyRecord::new(0), 0).unwrap();
        assert_eq!((started.phase, started.anomalies, started.anomaly_base), (phase, past, 0), "past {past}");
        drop(s.into_parts());
        assert_eq!(restart(&w, 2).key(0).map(|k| k.phase), Some(phase), "past {past} after a restart");
    }
}

/// A new key that is `Active` at `F − 1` is written; at `F` it is `Value` and nothing is written.
#[test]
fn a_new_key_at_f_minus_one_is_written_and_at_f_is_refused() {
    let lo = 1 << 20;
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    let mut under = record(lo, 0);
    under.anomalies = F - 1;
    under.anomaly_base = 0;
    assert_eq!(s.commit_new_key(0, &item(1), &under, 0), Ok(()));
    assert_eq!(s.key(0).map(|k| (k.phase, k.anomalies)), Some((Phase::Active, F - 1)));
    let before = (w.borrow().non_blank(), w.borrow().regs, w.borrow().counter);
    let mut over = record(lo, 0);
    over.anomalies = F;
    over.anomaly_base = 0;
    assert_eq!(s.commit_new_key(1, &item(2), &over, 0), Err(CommitError::Value));
    assert_eq!((w.borrow().non_blank(), w.borrow().regs, w.borrow().counter), before, "no word, register or counter");
    assert_eq!(s.key(1), None);
}

/// Through `commit_key`: `Active` at base + `F` is `Value` with registers and counter unchanged; the same counts as
/// `FrozenAnomaly` commit; `Active` at base + `F − 1` commits; the unfreeze form (base raised to the count) commits.
#[test]
fn active_at_f_past_the_base_is_refused_and_the_frozen_and_unfreeze_forms_commit() {
    let (w, s) = provisioned();
    let mut s = s;
    let lo = 1 << 20;
    let mut under = record(lo, 0);
    under.anomalies = F - 1;
    under.anomaly_base = 0;
    assert_eq!(s.commit_key(0, &under), Ok(under), "Active at F − 1");
    let before = (w.borrow().regs, w.borrow().counter);
    let mut over = under;
    over.anomalies = F;
    assert_eq!(s.commit_key(0, &over), Err(CommitError::Value), "Active at F");
    assert_eq!((w.borrow().regs, w.borrow().counter), before, "registers and counter");
    assert_eq!(s.key(0).map(|k| (k.phase, k.anomalies)), Some((Phase::Active, F - 1)));
    let mut frozen = over;
    frozen.phase = Phase::FrozenAnomaly;
    assert_eq!(s.commit_key(0, &frozen), Ok(frozen), "the same counts as FrozenAnomaly");
    let mut thawed = frozen;
    thawed.phase = Phase::Active;
    thawed.anomaly_base = thawed.anomalies;
    assert_eq!(s.commit_key(0, &thawed), Ok(thawed), "unfreeze: base raised to the count");
}
