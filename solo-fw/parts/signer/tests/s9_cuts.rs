//! One leaf, one message, under a store cut at each of the three commits, both ways.
mod common;

use common::*;
use solo_api::records::*;
use solo_api::seams::CommitError;
use solo_api::wire::Begun;
use solo_api::*;

const FIRST: u32 = GENERAL_START;

/// What one run came to: Begin's answer, and Finish's.
struct Attempt {
    begun: Option<Begun>,
    result: Result<Signed, Refusal>,
}

/// Over all the runs of one scenario: which message opened at a leaf, and R0 of a leaf for which message.
#[derive(Default)]
struct Ledger {
    opened: Vec<(u32, Message)>,
    r0: Vec<(u32, Message, Node)>,
}

impl Ledger {
    /// Begin, the grind, Finish, as far as it gets. `again`: the path of the open entry's leaf, not the next one's.
    fn run(&mut self, rig: &mut Rig, body: &[u8], again: bool) -> Attempt {
        let status = rig.key_status(0).expect("key 0");
        let e = if again { status.open.unwrap_or(status.next_leaf) } else { status.next_leaf };
        let begun = match rig.begin_at(0, 0, body, e) {
            Ok(Reply::Begun(begun)) => Some(begun),
            answer => return Attempt { begun: None, result: answer.map(|_| panic!("a signature from nothing")) },
        }
        .expect("begun");
        self.r0.push((begun.e, begun.m, begun.r0));
        let (c, before) = (rig.grind(0, begun.e, &begun.m, &begun.r0), rig.events.list().len());
        let result = rig.finish(0, begun.e, &begun.m, c).map(|reply| match reply {
            Reply::Signed { signature, .. } => Signed { e: begun.e, r0: begun.r0, m: begun.m, c, signature, reveal: None },
            Reply::Begun(_) => panic!("Finish signs"),
        });
        rig.events.list()[before..].iter().filter(|ev| ev.starts_with("lean.open ")).for_each(|ev| {
            self.opened.push((ev["lean.open ".len()..].parse().expect("a leaf"), begun.m));
        });
        Attempt { begun: Some(begun), result }
    }

    /// A leaf opens at most once, for one message; R0 of a leaf goes with one message, always the same bytes.
    fn check(&self) {
        for (e, m) in &self.opened {
            assert_eq!(self.opened.iter().filter(|(leaf, _)| leaf == e).count(), 1, "leaf {e} opened twice");
            assert!(self.r0.iter().all(|(leaf, r0m, _)| leaf != e || r0m == m), "leaf {e}: R0 went with another message");
        }
        for (e, m, r0) in &self.r0 {
            assert!(self.r0.iter().all(|(leaf, r0m, r)| leaf != e || (r0m == m && r == r0)), "leaf {e}: R0 for two messages, or two values");
        }
    }
}

/// The cut at commit `nth` (1 and 2 in Begin, 3 in Finish), the `cut` way; then after a restart (a) the same request,
/// or (b) another message the rules allow.
fn scenario(nth: u64, cut: Cut, same: bool) {
    let (b1, b2) = (body(&[10, 11], 1), body(&[10, 12], 2));
    let mut rig = Rig::new(1);
    let (m1, m2) = (rig.message(0, &b1), rig.message(0, &b2));
    rig.store.cut(nth, CommitError::Flash, cut);
    let mut ledger = Ledger::default();
    let first = ledger.run(&mut rig, &b1, false);
    assert_eq!(first.result.as_ref().map(|_| ()).map_err(|r| *r), Err(Refusal::CommitFailed), "commit {nth} {cut:?}");
    // Only the commits before the cut landed, and the cut itself when it was written.
    let landed = nth - 1 + u64::from(cut == Cut::Written);
    assert_eq!(rig.store.seq(), landed, "commit {nth} {cut:?}");
    // R0 is the seed's, the message's and the leaf's, whether or not Begin could answer.
    let r0 = rig.r0_of(0, &m1, FIRST);
    if let Some(begun) = first.begun {
        assert_eq!((begun.e, begun.r0), (FIRST, r0), "commit {nth} {cut:?}");
    }
    let c = rig.grind(0, FIRST, &m1, &r0);
    let entry = |r0, stage| Some(InFlight { e: FIRST, m: m1, r0, stage });
    let expected = match (nth, cut) {
        (1, Cut::Unwritten) => None,
        (1, _) | (2, Cut::Unwritten) => entry(None, Stage::Open),
        (2, _) | (3, Cut::Unwritten) => entry(Some(r0), Stage::Open),
        _ => entry(Some(r0), Stage::Committed { c }),
    };
    assert_eq!(rig.store.record(0).expect("key 0").in_flight, expected, "commit {nth} {cut:?}");

    rig = rig.restart();
    if nth == 3 {
        // The same Finish after the restart: the entry is open but its path is gone; or it never opens again.
        let again = rig.finish(0, FIRST, &m1, c);
        let code = if cut == Cut::Written { Refusal::NoOpenEntry } else { Refusal::BeginAgain };
        assert_eq!(again.map_err(|r| r), Err(code), "commit 3 {cut:?}");
        for _ in 0..3 {
            assert_eq!(rig.finish(0, FIRST, &m1, c).map_err(|r| r), Err(code), "commit 3 {cut:?}, for good");
        }
        assert_eq!(rig.events.count("lean.open "), 0, "nothing was unsealed");
    }
    let second = ledger.run(&mut rig, if same { &b1 } else { &b2 }, same);
    let signed = second.result.unwrap_or_else(|r| panic!("commit {nth} {cut:?} same {same}: {r:?}"));
    assert!(rig.trees[0].verifies(&signed.m, &signed.signature), "commit {nth} {cut:?} same {same}");
    assert_eq!(signed.m, if same { m1 } else { m2 });
    let moved = if same { nth == 3 && cut == Cut::Written } else { !(nth == 1 && cut == Cut::Unwritten) };
    assert_eq!(signed.e, FIRST + u32::from(moved), "commit {nth} {cut:?} same {same}");
    ledger.check();
}

#[test]
fn a_cut_at_each_commit_both_ways() {
    for nth in 1..=3 {
        for cut in [Cut::Unwritten, Cut::Written] {
            for same in [true, false] {
                scenario(nth, cut, same);
            }
        }
    }
}
