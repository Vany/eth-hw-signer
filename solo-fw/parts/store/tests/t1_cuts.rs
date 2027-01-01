//! The cut table. A script runs once to count its steps; then every step is the last one that happens, in every
//! mode, and the board starts again, is looked at, and goes on to the end of the script.
// Each test file uses a part of the shared world.
#[allow(dead_code)]
mod common;
use common::fmt;
use common::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Provision(u8),
    NewKey(u8, u32),
    Key(u8, u32),
    Board,
    Idle,
    Wipe,
}
use Action::*;

fn lo(slot: u8) -> u32 {
    1 << (20 + slot)
}

/// Provision, two keys, 5 commits on each, a board commit, commits until a compaction and 3 more, idle past the wait,
/// wipe, provision again.
fn script() -> Vec<Action> {
    let mut a = vec![Provision(1), NewKey(0, lo(0)), NewKey(1, lo(1))];
    for slot in 0..2u8 {
        for step in 1..=5u32 {
            a.push(Key(slot, step));
        }
    }
    a.push(Board);
    a.extend((0..25).map(|_| Board));
    a.extend([Idle, Wipe, Provision(2)]);
    a
}

/// What the script has had back: the last record of each key whose commit returned `Ok`, and the highest monotone fields.
#[derive(Clone)]
struct Track {
    last_ok: [Option<KeyRecord>; K_MAX],
    max_leaf: [u32; K_MAX],
    max_marks: [Marks; K_MAX],
}

impl Track {
    fn new() -> Self {
        Track { last_ok: [None; K_MAX], max_leaf: [0; K_MAX], max_marks: [Marks::default(); K_MAX] }
    }
    fn note(&mut self, slot: u8, r: &KeyRecord) {
        self.last_ok[usize::from(slot)] = Some(*r);
        self.max_leaf[usize::from(slot)] = self.max_leaf[usize::from(slot)].max(r.next_leaf);
        let m = &mut self.max_marks[usize::from(slot)];
        m.block_slot_next = m.block_slot_next.max(r.marks.block_slot_next);
        m.att_target_next = m.att_target_next.max(r.marks.att_target_next);
        m.att_source_min = m.att_source_min.max(r.marks.att_source_min);
        m.prefs_slot_next = m.prefs_slot_next.max(r.marks.prefs_slot_next);
        m.ptc_slot_next = m.ptc_slot_next.max(r.marks.ptc_slot_next);
    }
    /// No field of the monotone ones is lower than any value ever returned.
    fn monotone(&self, s: &Solo) {
        for slot in 0..K_MAX {
            if let Some(k) = s.key(slot as u8) {
                assert!(k.next_leaf >= self.max_leaf[slot], "slot {slot}: next_leaf {} below {}", k.next_leaf, self.max_leaf[slot]);
                let (m, h) = (&k.marks, &self.max_marks[slot]);
                assert!(m.block_slot_next >= h.block_slot_next && m.att_target_next >= h.att_target_next && m.att_source_min >= h.att_source_min && m.prefs_slot_next >= h.prefs_slot_next && m.ptc_slot_next >= h.ptc_slot_next, "slot {slot}: marks {m:?} below {h:?}");
            }
        }
    }
}

fn act(w: &Rc<RefCell<World>>, s: &mut Solo, a: Action, t: &mut Track) -> Result<(), CommitError> {
    let r = act_once(w, s, a, t);
    // When a call answers `RetryLater`, the script calls `idle` past the wait and tries again.
    if r == Err(CommitError::RetryLater) && !matches!(a, Idle) {
        // A cut boot paces commits: open that wait first, without the 600 s erase wait.
        let wait = s.pacing().1;
        if wait > 0 {
            s.idle(wait);
            let r = act_once(w, s, a, t);
            if r != Err(CommitError::RetryLater) {
                return r;
            }
        }
        s.idle(600_000);
        return act_once(w, s, a, t);
    }
    r
}

fn act_once(_w: &Rc<RefCell<World>>, s: &mut Solo, a: Action, t: &mut Track) -> Result<(), CommitError> {
    match a {
        Provision(seed) => {
            if s.state() == BoardState::Ready {
                return Ok(());
            }
            s.provision(&identity(seed), &blob(100), &board())
        }
        // An arrival that landed before the cut has nothing left to do.
        NewKey(slot, leaf) => {
            if let Some(k) = s.key(slot) {
                t.note(slot, k);
                return Ok(());
            }
            s.commit_new_key(slot, &item(slot + 1), &record(leaf, 0), 0).map(|_| t.note(slot, &record(leaf, 0)))
        }
        Key(slot, step) => s.commit_key(slot, &record(lo(slot), step)).map(|r| t.note(slot, &r)),
        Board => s.commit_board(&board()),
        Idle => {
            s.idle(600_000);
            Ok(())
        }
        Wipe => {
            if s.state() == BoardState::AwaitProvisioning {
                return Ok(());
            }
            s.wipe(&[9; 32]).map(|_| t.last_ok = [None; K_MAX])
        }
    }
}

/// The script goes on after a restart: a frozen board is wiped and provisioned first; a factory board ends the run.
fn recover(w: &Rc<RefCell<World>>, s: &mut Solo, t: &mut Track) -> bool {
    match s.state() {
        BoardState::Factory => false,
        BoardState::Frozen(_) => {
            let mut t2 = Track::new();
            must(act(w, s, Wipe, &mut t2));
            must(act(w, s, Provision(1), &mut t2));
            t.last_ok = [None; K_MAX];
            s.state() == BoardState::Ready        }
        _ => true,
    }
}

struct Plan {
    snaps: Vec<Snap>,
    before: Vec<u64>,
    tracks: Vec<Track>,
    kinds: Vec<StepKind>,
    total: u64,
}

/// The script once, uncut: a snapshot before every action and the kind of every step.
fn plan(actions: &[Action]) -> Plan {
    let w = world();
    let mut s = restart(&w, 2);
    let mut t = Track::new();
    let mut p = Plan { snaps: Vec::new(), before: Vec::new(), tracks: Vec::new(), kinds: Vec::new(), total: 0 };
    for a in actions {
        let snap = w.borrow().snap();
        p.before.push(snap.steps);
        p.snaps.push(snap);
        p.tracks.push(t.clone());
        act(&w, &mut s, *a, &mut t).unwrap_or_else(|e| panic!("{a:?}: {e:?}"));
        p.kinds.extend(w.borrow().since(&p.snaps[p.snaps.len() - 1]));
    }
    p.total = w.borrow().steps;
    assert!(p.snaps[1].regs[1] != 0, "the first provisioning set Last");
    assert!(p.snaps.iter().any(|s| s.regs[1] / 8192 != p.snaps[1].regs[1] / 8192), "a compaction happened");
    assert_eq!(s.state(), BoardState::Ready);
    p
}

thread_local! {
    static CELL: RefCell<String> = RefCell::new(String::new());
}

fn rle(kinds: Vec<StepKind>) -> Vec<(StepKind, usize)> {
    let mut out = Vec::new();
    for k in kinds {
        if out.last().is_some_and(|(l, _)| *l == k) { out.last_mut().unwrap().1 += 1; } else { out.push((k, 1)); }
    }
    out
}

fn must(r: Result<(), CommitError>) {
    assert!(r.is_ok(), "{r:?}");
}

/// After a restart inside action `i`: the state is as the script stands, each key's record is the last one whose commit
/// returned `Ok` or the one that was being written, nothing lower than any value ever returned, the counter never fell.
fn look(w: &Rc<RefCell<World>>, s: &Solo, t: &Track, i: usize, a: Action, counter_before: u32, cuts_before: u32) -> bool {
    let (last, counter, written) = { let w = w.borrow(); (w.regs[1], w.counter, w.non_blank() > 0 || w.unreadable.iter().any(|&u| u)) };
    assert!(counter >= counter_before, "the counter fell");
    assert_cuts_counted(w, s, cuts_before);
    if i == 0 {
        // A cut inside the first provisioning: AwaitProvisioning while every word reads blank; Factory with written
        // words and no complete manifest ends the run; Frozen(CounterLost) with a complete manifest and `Last` still 0.
        if !written {
            assert_eq!(s.state(), BoardState::AwaitProvisioning);
        } else if last == 0 {
            assert_ne!(s.state(), BoardState::Ready, "a manifest found with Last = 0 is never accepted");
            if s.state() == BoardState::Factory {
                return false;
            }
            assert_eq!(s.state(), BoardState::Frozen(Freeze::CounterLost));
        } else {
            assert_eq!(s.state(), BoardState::Ready);
        }
    } else {
        assert!(matches!(s.state(), BoardState::Ready | BoardState::AwaitProvisioning), "{:?}", s.state());
        // A manifest found with `Last` = 0 is never accepted.
        if last == 0 {
            assert_ne!(s.state(), BoardState::Ready);
        }
    }
    for slot in 0..K_MAX {
        let got = s.key(slot as u8).copied();
        let writing = match a {
            NewKey(k, leaf) if usize::from(k) == slot => Some(record(leaf, 0)),
            Key(k, step) if usize::from(k) == slot => Some(record(lo(k), step)),
            _ => None,
        };
        // Only a wipe that took effect may leave a slot empty that had a key.
        let written = got.is_some() && got == writing || got.is_none() && a == Wipe && s.state() == BoardState::AwaitProvisioning;
        assert!(got == t.last_ok[slot] || written, "slot {slot}: {got:?} is neither {:?} nor {writing:?}", t.last_ok[slot]);
    }
    t.monotone(s);
    true
}

/// The rest of the script, with at most one more cut: `again` = (steps after the restart until it, mode).
fn go_on(w: &Rc<RefCell<World>>, s: &mut Solo, actions: &[Action], from: usize, t: &mut Track, counter_before: u32, again: Option<(u64, Mode)>) {
    let mut log = Vec::new();
    let mut again = again;
    for (i, a) in actions.iter().enumerate().skip(from) {
        if !recover(w, s, t) {
            return;
        }
        let snap = w.borrow().snap();
        log.push(format!("#{i} {a:?} before regs {:x?} steps {} erases {}", w.borrow().regs, w.borrow().steps, w.borrow().erases));
        if let Some((k, mode)) = again.take() {
            let base = w.borrow().steps;
            w.borrow_mut().cut_at(base + k, mode);
            let _ = act(w, s, *a, t);
            if w.borrow().dead {
                let cuts_before = w.borrow().regs[3];
                *s = restart(w, 2);
                if !look(w, s, t, i, *a, counter_before, cuts_before) || !recover(w, s, t) {
                    return;
                }
            }
            w.borrow_mut().restart();
        }
        let r = act(w, s, *a, t);
        log.push(format!("#{i} {a:?} {:?} rle {:?} regs {:x?} last_err {:?}", r, rle(w.borrow().since(&snap)), w.borrow().regs, w.borrow().last_err));
        if r.is_err() {
            panic!("action {a:?} (#{i}) after a restart: {r:?}; regs {:x?} steps {} cut {:?}\n{}", w.borrow().regs, w.borrow().steps, CELL.with(|c| c.borrow().clone()), log.join("\n"));
        }
    }
    assert_eq!(s.state(), BoardState::Ready, "the end of the script");
    let id = s.identity().unwrap();
    assert_eq!((id.board_id, id.admin_hash, id.rdp_level), (identity(2).board_id, identity(2).admin_hash, 2));
}

/// One cell of the table: step `n` inside action `i` is the last one that happens, in `mode`.
fn run_cell(p: &Plan, actions: &[Action], n: u64, i: usize, mode: Mode, again: Option<(u64, Mode)>) {
    CELL.with(|c| *c.borrow_mut() = format!("n {n} action {i} mode {mode:?} again {again:?}"));
    let w = world();
    w.borrow_mut().restore(&p.snaps[i]);
    let t0 = w.borrow().counter;
    let mut s = open(&w, 2);
    let mut t = p.tracks[i].clone();
    w.borrow_mut().cut_at(n, mode);
    let _ = act(&w, &mut s, actions[i], &mut t);
    assert!(w.borrow().dead, "step {n} is the last thing that happens");
    drop(s.into_parts());
    let cuts_before = w.borrow().regs[3];
    let mut s = restart(&w, 2);
    if !look(&w, &s, &t, i, actions[i], t0, cuts_before) {
        return;
    }
    go_on(&w, &mut s, actions, i, &mut t, t0, again);
}

fn table(part: usize, parts: usize) {
    let actions = script();
    let p = plan(&actions);
    assert_eq!(p.kinds.len() as u64, p.total);
    let action_of = |n: u64| p.before.iter().rposition(|&b| b <= n).unwrap();
    for n in (0..p.total).skip(part).step_by(parts) {
        let i = action_of(n);
        let kind = p.kinds[n as usize];
        for mode in Mode::of(kind) {
            run_cell(&p, &actions, n, i, *mode, None);
        }
        // Two cuts in a row: the second in the work after the restart, at its first step or later on.
        if n % 7 == 0 {
            for k in [0u64, 1, 400] {
                for mode2 in [Mode::Nothing, Mode::Landed, Mode::Garbage(3), Mode::EccNmi, Mode::BlankNow(4), Mode::EraseNothing, Mode::EraseHalfGarbage(6), Mode::EraseHalfUnreadable, Mode::EraseDone, Mode::Before, Mode::After] {
                    run_cell(&p, &actions, n, i, Mode::of(kind)[(k as usize) % Mode::of(kind).len()], Some((k, mode2)));
                }
            }
        }
    }
}

#[test]
fn cut_table_1() {
    table(0, 8);
}
#[test]
fn cut_table_2() {
    table(1, 8);
}
#[test]
fn cut_table_3() {
    table(2, 8);
}
#[test]
fn cut_table_4() {
    table(3, 8);
}
#[test]
fn cut_table_5() {
    table(4, 8);
}
#[test]
fn cut_table_6() {
    table(5, 8);
}
#[test]
fn cut_table_7() {
    table(6, 8);
}
#[test]
fn cut_table_8() {
    table(7, 8);
}

fn lo0() -> u32 {
    1 << 20
}

/// Provision, one key; cut the next commit after `Next` has moved.
fn cut_commit() -> (Rc<RefCell<World>>, Solo) {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    s.commit_new_key(0, &item(1), &record(lo0(), 0), 0).unwrap();
    s.commit_new_key(1, &item(2), &cold(lo0()), 0).unwrap();
    let base = w.borrow().steps;
    w.borrow_mut().cut_at(base, Mode::After);
    assert!(s.commit_key(0, &record(lo0(), 1)).is_err());
    drop(s.into_parts());
    let s = restart(&w, 2);
    (w, s)
}

fn held(w: &Rc<RefCell<World>>) -> (Vec<[u8; 16]>, [u32; 4], u32, u64) {
    let w = w.borrow();
    (w.words.clone(), w.regs, w.counter, w.steps)
}

/// The cut count: lower 16 bits of `Cuts`.
fn cuts_count(w: &Rc<RefCell<World>>) -> u32 {
    w.borrow().regs[3] & 0xFFFF
}

/// `Next` as the store packs it into `Cuts`: segment in 2 bits, offset in 14.
fn next_mark(next: u32) -> u32 {
    let (mut seg, mut off) = ((next >> 16) as usize, (next & 0xFFFF) as usize);
    if !(seg < 4 && off <= 8192) {
        (seg, off) = (0, 8192);
    }
    ((seg as u32) << 14) | off as u32
}

/// `Next` lies beyond `Last`'s manifest, or in another segment.
fn next_beyond_last(w: &World) -> bool {
    let last = w.regs[1];
    if last == 0 {
        return false;
    }
    let at = last as usize - 1;
    let Some((_, _, words)) = fmt::header(w, at) else { return false };
    if fmt::read_manifest(w, at).is_none() {
        return false;
    }
    let next = w.regs[0];
    let (mut seg, mut off) = ((next >> 16) as usize, (next & 0xFFFF) as usize);
    if !(seg < 4 && off <= 8192) {
        (seg, off) = (0, 8192);
    }
    let end = at + 2 + words;
    seg != at / 8192 || seg * 8192 + off > end
}

/// On a `Ready` boot, `Cuts` rises exactly when this `Next` is a new cut.
fn assert_cuts_counted(w: &Rc<RefCell<World>>, s: &Solo, cuts_before: u32) {
    let after = w.borrow().regs[3];
    let rise = {
        let w = w.borrow();
        s.state() == BoardState::Ready && next_beyond_last(&w) && (cuts_before >> 16) != next_mark(w.regs[0])
    };
    if rise {
        assert_eq!(after & 0xFFFF, (cuts_before & 0xFFFF).saturating_add(1), "Cuts rises on a new cut");
    } else {
        assert_eq!(after & 0xFFFF, cuts_before & 0xFFFF, "Cuts stays when this boot is not a new cut");
    }
}

#[test]
fn clock_every_200_ms_opens_the_wait_without_idle() {
    let (w, mut s) = cut_commit();
    assert_eq!(s.pacing(), (1, 2000));
    let before = held(&w);
    for t in (200..2000).step_by(200) {
        s.clock(t);
        assert_eq!(s.commit_key(0, &record(lo0(), 1)), Err(CommitError::RetryLater), "at {t}");
        assert_eq!(held(&w), before, "nothing written at {t}");
    }
    s.clock(2000);
    assert_eq!(s.pacing(), (1, 0));
    s.commit_key(0, &record(lo0(), 1)).unwrap();
}

#[test]
fn a_cut_write_then_boot_paces_the_next_commit() {
    let (w, mut s) = cut_commit();
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(cuts_count(&w), 1, "Cuts");
    assert_eq!(s.pacing(), (1, 2000));
    let before = held(&w);
    assert_eq!(s.commit_key(0, &record(lo0(), 1)), Err(CommitError::RetryLater));
    assert_eq!(held(&w), before, "nothing written");
    s.idle(1999);
    assert_eq!(s.commit_key(0, &record(lo0(), 1)), Err(CommitError::RetryLater));
    assert_eq!(held(&w), before, "nothing written");
    s.idle(2000);
    assert_eq!(s.pacing(), (1, 0));
    s.commit_key(0, &record(lo0(), 1)).unwrap();
}

#[test]
fn one_cut_then_nine_plain_reboots_counts_once() {
    let (w, s) = cut_commit();
    assert_eq!(cuts_count(&w), 1);
    assert_eq!(s.pacing(), (1, 2000));
    drop(s.into_parts());
    for _ in 0..9 {
        let s = restart(&w, 2);
        assert_eq!(cuts_count(&w), 1, "a plain reboot does not count the same cut again");
        assert_eq!(s.pacing(), (1, 2000));
        drop(s.into_parts());
    }
}

#[test]
fn idle_then_reboot_with_no_commit_leaves_count_0() {
    let (w, mut s) = cut_commit();
    s.idle(600_000);
    assert_eq!(cuts_count(&w), 0);
    drop(s.into_parts());
    let s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(cuts_count(&w), 0, "the stored Next is not counted again");
    assert_eq!(s.pacing(), (0, 0));
}

#[test]
fn a_second_new_cut_counts_again() {
    let (w, mut s) = cut_commit();
    s.idle(600_000);
    drop(s.into_parts());
    let mut s = restart(&w, 2);
    assert_eq!(cuts_count(&w), 0);
    let base = w.borrow().steps;
    w.borrow_mut().cut_at(base, Mode::After);
    assert!(s.commit_key(0, &record(lo0(), 1)).is_err());
    drop(s.into_parts());
    let s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(cuts_count(&w), 1);
    assert_eq!(s.pacing(), (1, 2000));
}

#[test]
fn idle_at_600_s_clears_cuts_and_599_999_does_not() {
    let (w, mut s) = cut_commit();
    s.idle(599_999);
    assert_eq!(cuts_count(&w), 1);
    s.idle(600_000);
    assert_eq!(cuts_count(&w), 0);
    assert_ne!(w.borrow().regs[3], 0, "the counted Next stays in the upper bits");
    assert_eq!(s.pacing(), (0, 0));
}

#[test]
fn a_clean_boot_leaves_cuts_unchanged() {
    let (w, mut s) = cut_commit();
    assert_eq!(cuts_count(&w), 1);
    s.idle(2000);
    s.commit_key(0, &record(lo0(), 1)).unwrap();
    drop(s.into_parts());
    let packed = w.borrow().regs[3];
    let s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(w.borrow().regs[3], packed, "a clean boot leaves Cuts");
    assert_eq!(s.pacing(), (1, 2000));
}

#[test]
fn no_commit_path_writes_while_waiting() {
    let (w, mut s) = cut_commit();
    let before = held(&w);
    assert_eq!(s.commit_key(0, &record(lo0(), 1)), Err(CommitError::RetryLater));
    assert_eq!(s.commit_new_key(2, &item(3), &record(lo0(), 0), 0), Err(CommitError::RetryLater));
    assert_eq!(s.commit_start(1, &record(lo0(), 0), 0), Err(CommitError::RetryLater));
    assert_eq!(s.release(&pubkey_hash(&item(1).pubkey)), Err(CommitError::RetryLater));
    assert_eq!(s.commit_board(&board()), Err(CommitError::RetryLater));
    assert_eq!(held(&w), before, "no word, register or counter");
}

/// Every erase fails until the ring has no erased segment but the spare: the key commit answers `RetryLater`, nothing
/// written, and `starved` says so until an erase has worked.
#[test]
fn a_key_commit_without_an_erased_segment_is_starved() {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    s.commit_new_key(0, &item(1), &record(lo0(), 0), 0).unwrap();
    w.borrow_mut().erase_fail = (0..64).collect();
    let mut step = 0;
    let refused = loop {
        step += 1;
        assert!(step < 2000, "the ring never filled");
        assert!(!s.starved(), "commit {step}");
        if let Err(e) = s.commit_key(0, &record(lo0(), step)) {
            break e;
        }
    };
    assert_eq!(refused, CommitError::RetryLater);
    assert!(s.starved());
    let before = held(&w);
    assert_eq!(s.commit_key(0, &record(lo0(), step)), Err(CommitError::RetryLater));
    assert_eq!(held(&w), before, "no word, register or counter");
    w.borrow_mut().erase_fail = Vec::new();
    s.clock(600_000);
    assert!(s.starved(), "time alone erases nothing");
    s.idle(600_000);
    assert!(!s.starved());
    s.commit_key(0, &record(lo0(), step)).unwrap();
}

#[test]
fn a_cut_compaction_counts_as_a_cut() {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    s.commit_new_key(0, &item(1), &record(lo0(), 0), 0).unwrap();
    while (w.borrow().regs[0] as usize & 0xFFFF) + 770 <= 8192 {
        s.commit_board(&board()).unwrap();
    }
    let last_seg = w.borrow().regs[1] / 8192;
    let snap = w.borrow().snap();
    let mut found = false;
    for k in 0..400u64 {
        drop(s.into_parts());
        w.borrow_mut().restore(&snap);
        s = open(&w, 2);
        let base = w.borrow().steps;
        w.borrow_mut().cut_at(base + k, Mode::After);
        let _ = s.commit_board(&board());
        if !w.borrow().dead {
            break;
        }
        drop(s.into_parts());
        s = restart(&w, 2);
        let next_seg = w.borrow().regs[0] >> 16;
        if s.state() == BoardState::Ready && next_seg != last_seg {
            assert_eq!(cuts_count(&w), 1, "a cut compaction counts");
            found = true;
            break;
        }
    }
    assert!(found, "a cut left Next in another segment than Last");
}

#[test]
fn the_wait_caps_at_600_s_from_count_10_and_from_32() {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    drop(s.into_parts());
    for count in [10u32, 32, 40] {
        w.borrow_mut().regs[3] = count;
        let s = restart(&w, 2);
        assert_eq!(s.state(), BoardState::Ready);
        assert_eq!(s.pacing(), (count, 600_000), "count {count}");
        drop(s.into_parts());
    }
}

#[test]
fn a_cuts_read_back_mismatch_freezes_with_counter_fault() {
    let w = world();
    let mut s = restart(&w, 2);
    s.provision(&identity(1), &blob(100), &board()).unwrap();
    s.commit_new_key(0, &item(1), &record(lo0(), 0), 0).unwrap();
    let base = w.borrow().steps;
    w.borrow_mut().cut_at(base, Mode::After);
    assert!(s.commit_key(0, &record(lo0(), 1)).is_err());
    drop(s.into_parts());
    w.borrow_mut().cuts_lie = Some(0xFFFF_FFFF);
    let s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Frozen(Freeze::CounterFault));
}

#[test]
fn registers_lost_during_a_wait_freeze_the_next_commit() {
    let (w, mut s) = cut_commit();
    assert_eq!(s.commit_key(0, &record(lo0(), 1)), Err(CommitError::RetryLater));
    w.borrow_mut().lose_registers();
    w.borrow_mut().counter = 0;
    let programs = w.borrow().programs;
    s.clock(1);
    assert!(matches!(s.commit_key(0, &record(lo0(), 1)), Err(CommitError::State(BoardState::Frozen(Freeze::CounterLost)))));
    assert_eq!(w.borrow().programs, programs, "no flash write");
}

#[test]
fn a_count_reading_0_with_last_intact_keeps_the_wait() {
    let (w, mut s) = cut_commit();
    w.borrow_mut().regs[Register::Cuts as usize] = 0;
    s.clock(1);
    assert_eq!(s.commit_key(0, &record(lo0(), 1)), Err(CommitError::RetryLater));
    assert!(s.pacing().1 > 0, "a wait still on is reported");
    s.clock(600_000);
    s.commit_key(0, &record(lo0(), 1)).unwrap();
}

#[test]
fn a_later_smaller_now_ms_never_shortens_the_wait() {
    let (_w, mut s) = cut_commit();
    s.clock(1500);
    let wait = s.pacing().1;
    assert_eq!(wait, 500);
    s.clock(1000);
    assert_eq!(s.pacing().1, 500, "the wait already earned stays");
    assert_eq!(s.commit_key(0, &record(lo0(), 1)), Err(CommitError::RetryLater));
    s.clock(2000);
    s.commit_key(0, &record(lo0(), 1)).unwrap();
}

#[test]
fn the_count_saturates_at_65535() {
    let (w, mut s) = cut_commit();
    s.idle(2000);
    s.commit_key(0, &record(lo0(), 1)).unwrap();
    let mark = w.borrow().regs[3] & 0xFFFF_0000;
    w.borrow_mut().regs[3] = mark | 65535;
    let base = w.borrow().steps;
    w.borrow_mut().cut_at(base, Mode::After);
    assert!(s.commit_key(0, &record(lo0(), 2)).is_err());
    drop(s.into_parts());
    let s = restart(&w, 2);
    assert_eq!(s.state(), BoardState::Ready);
    assert_eq!(cuts_count(&w), 65535, "the count saturates");
}

#[test]
fn a_cuts_read_back_mismatch_in_the_600_s_clear_freezes() {
    let (w, mut s) = cut_commit();
    w.borrow_mut().cuts_lie = Some(0xFFFF_FFFF);
    s.clock(600_000);
    assert_eq!(s.state(), BoardState::Frozen(Freeze::CounterFault));
}
