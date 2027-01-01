//! The trap this format exists for. And: a byte flipped in a record makes it not complete; the longest range and a
//! cold copy's zero come back as written.
// Each test file uses a part of the shared world.
#[allow(dead_code)]
mod common;
use common::fmt;
use common::*;

/// A key's record X is cut before its manifest; the next commit writes Y with the same id, `seq` and `A_rec` elsewhere;
/// then X is put back complete. The head is Y, at the manifest's address, whether X says less or more.
fn trap(x_leaf: u32) {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    let lo = 1 << 20;
    s.commit_new_key(0, &item(1), &record(lo, 0), 0).unwrap();
    s.commit_key(0, &record(lo, 1)).unwrap();
    let (x_at, base) = { let w = w.borrow(); (w.regs[0] as usize & 0xFFFF, w.steps) };
    // KEY_BODY is 424 bytes, 27 words; with header and final word the record is 29 words, so the final word is the
    // 29th program of the commit: cut there, nothing landed.
    w.borrow_mut().cut_at(base + 1 + 28, Mode::Nothing);
    assert!(s.commit_key(0, &record(lo, x_leaf - lo)).is_err());
    {
        let w = w.borrow();
        let (kind, _, words) = fmt::header(&w, x_at).unwrap();
        assert_eq!((kind, words), (fmt::KEY, 27));
        let n = words + 2;
        // Not complete: its body landed, its final word didn't, nor anything behind it.
        assert!(w.word(x_at + n - 2) != BLANK && w.word(x_at + n - 1) == BLANK);
    }
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(s.key(0), Some(&record(lo, 1)));
    after_cut(&mut s);
    // The same id, `seq` and `A_rec`: what a cut write left behind doesn't count.
    let y = s.commit_key(0, &record(lo, 1)).unwrap();
    assert_eq!(y.next_leaf, lo + 1);
    let (y_at, x_seq, x_a_rec) = {
        let w = w.borrow();
        let (heads, _, _, _) = fmt::read_manifest(&w, w.regs[1] as usize - 1).unwrap();
        let (_, _, y_at, y_seq) = heads.into_iter().find(|(k, i, _, _)| *k == fmt::KEY && *i == 0).unwrap();
        let x_seq = u64::from_be_bytes(w.word(x_at)[8..16].try_into().unwrap());
        assert_eq!(x_seq, y_seq);
        // X's own `A_rec` never landed; the board's counter hadn't moved, so it was Y's. The final word is at +28
        // of a 29-word record (27 body words + header + final).
        (y_at as usize, x_seq, u32::from_be_bytes(w.word(y_at as usize + 28)[8..12].try_into().unwrap()))
    };
    assert_ne!(y_at, x_at);
    // Put X back complete.
    let hash = pubkey_hash(&item(1).pubkey);
    let bytes = fmt::frame(fmt::KEY, 0, &fmt::key_body(&hash, 2, &record(lo, x_leaf - lo)), x_seq, x_a_rec);
    fmt::put(&mut w.borrow_mut(), x_at, &bytes);
    assert_eq!(fmt::header(&w.borrow(), x_at).unwrap().2, 27);
    drop(s.into_parts());
    // At boot: the head is the one at the manifest's address.
    let mut s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(s.key(0).map(|k| k.next_leaf), Some(lo + 1));
    after_cut(&mut s);
    // At the next commit.
    let r = s.commit_key(0, &record(lo, 3)).unwrap();
    assert_eq!(r.next_leaf, lo + 3);
    // And after a compaction.
    while w.borrow().regs[1] / 8192 == 0 {
        s.commit_board(&board()).unwrap();
    }
    drop(s.into_parts());
    let s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(s.key(0).map(|k| k.next_leaf), Some(lo + 3));
}

#[test]
fn a_cut_record_put_back_does_not_take_the_manifest_s_place() {
    trap(1 << 20);
    trap((1 << 20) + 9);
}

fn provisioned() -> (Rc<RefCell<World>>, Solo) {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    (w.clone(), s)
}

fn manifest_and_heads(w: &Rc<RefCell<World>>) -> Vec<usize> {
    let w = w.borrow();
    let (heads, _, _, _) = fmt::read_manifest(&w, w.regs[1] as usize - 1).unwrap();
    let mut ats = vec![w.regs[1] as usize - 1];
    for (kind, id, addr, _) in heads {
        let _ = (kind, id);
        ats.push(addr as usize);
    }
    ats
}

/// A byte flipped anywhere in a record makes it not complete.
#[test]
fn a_flipped_byte_makes_a_record_incomplete() {
    let (w, s) = provisioned();
    let mut s = s;
    s.commit_new_key(0, &item(1), &record(1 << 20, 2), 0).unwrap();
    drop(s.into_parts());
    let good = w.borrow().snap();
    let ats = manifest_and_heads(&w);
    let mut rng = 0x1234_5678_9abc_def0u64;
    for at in ats {
        let words = fmt::header(&w.borrow(), at).unwrap().2 + 2;
        for _ in 0..40 {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let byte = (rng >> 33) as usize % (words * 16);
            w.borrow_mut().restore(&good);
            {
                let mut w = w.borrow_mut();
                let i = at + byte / 16;
                w.words[i][byte % 16] ^= 1 << ((rng >> 13) & 7);
            }
            let s = restart(&w, 2);
            let damaged = s.state() != BoardState::Ready || s.key(0).map(|k| k.phase) != Some(Phase::Active);
            assert!(damaged, "word {at} byte {byte} flipped and nothing happened");
        }
    }
}

/// A cold copy's record with `next_leaf` 0 gives a tombstone with 0; a range up to 2^32 comes back as written.
#[test]
fn a_cold_copy_s_zero_and_the_widest_range_come_back() {
    let (w, s) = provisioned();
    let mut s = s;
    let mut wide = item(7);
    wide.range.hi = 1 << 32;
    wide.range.lo = u32::MAX - 1;
    s.commit_new_key(3, &wide, &cold(0), 0).unwrap();
    let t = s.board().unwrap().tombstones.iter().flatten().find(|t| t.slot == Some(3)).unwrap();
    assert_eq!((t.next_leaf, t.s_in), (0, 2));
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(s.item(3), Some(&wide));
    assert_eq!(s.key(3).map(|k| (k.phase, k.next_leaf)), Some((Phase::Cold, 0)));
    let started = s.commit_start(3, &KeyRecord::new(5), 0).unwrap();
    assert_eq!(started.next_leaf, u32::MAX - 1);
}
