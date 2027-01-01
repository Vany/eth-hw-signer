//! The real signer on the real store: provision, import, duties, restart, admin, freeze, and a cut Begin.
#![cfg(feature = "test-image")]

mod common;

use common::*;
use hal::{Flash, FlashError, Geometry};
use hal_mem::MemFlash;
use solo_api::records::*;
use solo_api::seams::{Anchor, Duties as _, Register, Retained, Store};
use solo_api::wire::{self, Act, Begin, Begun, Extension, Fee, Finish, KeyStatus, Writer, ADMIN, BEGIN, FINISH, KEY_STATUS, MAX_PAYLOAD, MAX_REPLY, POP, REVEAL_LEN, SIGNED, WORKING};
use solo_duty::IzarDuties;
use solo_api::*;
use solo_signer::{Parts, Platform, Signer};
use solo_store::SoloStore;
use std::cell::RefCell;
use std::rc::Rc;

const AUTH: &[u8] = b"authorized";
const BOARD: [u8; 32] = [7; 32];
const ADMIN_HASH: [u8; 32] = [9; 32];
const OTHER: [u8; 20] = [0xEE; 20];
const WORDS: usize = 32_768;

fn code<T>(answer: Result<T, Refusal>) -> Refusal {
    answer.err().unwrap_or_else(|| panic!("an answer where a refusal was due"))
}

/// Flash, registers and counter of one board. A cut at a write step kills the board until `wake`.
struct World {
    flash: MemFlash,
    regs: [u32; 4],
    counter: u32,
    dead: bool,
    steps: u64,
    cut_at: Option<u64>,
    /// The last cut fell on the counter's step: the record is written, the counter still one behind.
    cut_on_bump: bool,
}

impl World {
    fn new() -> Self {
        Self { flash: MemFlash::with_geometry(8192, 64), regs: [0; 4], counter: 0, dead: false, steps: 0, cut_at: None, cut_on_bump: false }
    }

    fn snap(&self) -> (MemFlash, [u32; 4], u32, u64) {
        (self.flash.clone(), self.regs, self.counter, self.steps)
    }

    fn restore(&mut self, s: (MemFlash, [u32; 4], u32, u64)) {
        (self.flash, self.regs, self.counter, self.steps) = s;
        self.dead = false;
        self.cut_at = None;
    }

    fn wake(&mut self) {
        self.dead = false;
        self.cut_at = None;
    }

    /// The next write step is counted; `false` if the board is dead or this step is the cut.
    fn write(&mut self) -> bool {
        if self.dead {
            return false;
        }
        self.steps += 1;
        if self.cut_at == Some(self.steps) {
            self.dead = true;
            self.cut_at = None;
            return false;
        }
        true
    }
}

#[derive(Clone)]
struct Handle(Rc<RefCell<World>>);

impl Flash for Handle {
    fn geometry(&self) -> Geometry {
        self.0.borrow().flash.geometry()
    }
    fn read_word(&self, addr: usize) -> Result<[u8; 16], FlashError> {
        let w = self.0.borrow();
        if w.dead || addr >= WORDS {
            Err(FlashError::EccNmi)
        } else {
            w.flash.read_word(addr)
        }
    }
    fn program_word(&mut self, addr: usize, word: [u8; 16]) -> Result<(), FlashError> {
        if !self.0.borrow_mut().write() {
            return Err(FlashError::PowerLoss);
        }
        self.0.borrow_mut().flash.program_word(addr, word)
    }
    fn erase_page(&mut self, page: usize) -> Result<(), FlashError> {
        if !self.0.borrow_mut().write() {
            return Err(FlashError::PowerLoss);
        }
        self.0.borrow_mut().flash.erase_page(page)
    }
}

impl Anchor for Handle {
    fn read(&self) -> u32 {
        self.0.borrow().counter
    }
    fn bump(&mut self) -> u32 {
        let alive = !self.0.borrow().dead;
        if !self.0.borrow_mut().write() {
            self.0.borrow_mut().cut_on_bump = alive;
            return self.0.borrow().counter;
        }
        let mut w = self.0.borrow_mut();
        w.counter = w.counter.saturating_add(1);
        w.counter
    }
}

impl Retained for Handle {
    fn get(&self, register: Register) -> u32 {
        let w = self.0.borrow();
        if w.dead { u32::MAX } else { w.regs[register as usize] }
    }
    fn set(&mut self, register: Register, value: u32) {
        if !self.0.borrow_mut().write() {
            return;
        }
        self.0.borrow_mut().regs[register as usize] = value;
    }
}

struct RealPlatform;

impl Platform for RealPlatform {
    type Store = SoloStore<Handle, Handle, Handle>;
    type Lean = Lean;
    type Duties = Duties;
    type Vault = Vault;
    type Admin = AdminDouble;
    type Tick = TickDouble;
    type Entropy = EntropyDouble;
}

/// What Begin or Finish answers.
enum Reply {
    Begun(Begun),
    Signed { signature: [u8; SIG_LEN] },
}

fn parse_reply(bytes: &[u8]) -> Reply {
    let Some((tag, rest)) = bytes.split_first() else { panic!("an empty reply") };
    match *tag {
        wire::BEGUN => Reply::Begun(Begun::read(rest).expect("a Begun")),
        wire::SIGNED => {
            let signature = rest[..SIG_LEN].try_into().expect("2264 bytes");
            Reply::Signed { signature }
        }
        _ => panic!("not a reply: {bytes:02x?}"),
    }
}

struct Host {
    world: Rc<RefCell<World>>,
    signer: Option<Signer<RealPlatform>>,
    lean: LeanHandle,
    vault: VaultHandle,
    tick: TickHandle,
    entropy: EntropyHandle,
    admin: AdminHandle,
    events: Events,
    tree: Tree,
    reply: [u8; MAX_REPLY],
    opened: Vec<(u32, Message)>,
}

impl Host {
    fn fresh() -> Self {
        let world = Rc::new(RefCell::new(World::new()));
        let (tick, entropy, admin, vault, lean) = (TickHandle::default(), EntropyHandle::default(), AdminHandle::default(), VaultHandle::default(), LeanHandle::default());
        tick.set(T0);
        admin.accept(AUTH);
        let mut host = Self {
            world,
            signer: None,
            lean,
            vault,
            tick,
            entropy,
            admin,
            events: Events::default(),
            tree: Tree::new([1; 32]),
            reply: [0; MAX_REPLY],
            opened: Vec::new(),
        };
        host.open();
        host
    }

    fn open(&mut self) {
        let h = Handle(self.world.clone());
        let store = SoloStore::open(h.clone(), h.clone(), h, 2);
        self.signer = Some(Signer::new(Parts {
            store,
            lean: Lean::new(self.lean.clone(), self.events.clone()),
            duties: Duties::new(self.events.clone()),
            vault: Vault::new(self.vault.clone(), self.events.clone()),
            admin: AdminDouble::new(self.admin.clone()),
            tick: TickDouble::new(self.tick.clone()),
            entropy: EntropyDouble::new(self.entropy.clone()),
        }));
    }

    /// Drop the signer and the store; keep flash, registers and counter; open again.
    fn restart(&mut self) {
        self.signer = None;
        self.world.borrow_mut().wake();
        self.open();
    }

    fn signer(&mut self) -> &mut Signer<RealPlatform> {
        self.signer.as_mut().expect("a signer")
    }

    fn call(&mut self, cmd: u8, payload: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.reply = [0; MAX_REPLY];
        let n = self.signer.as_mut().expect("a signer").handle(cmd, payload, &mut self.reply)?;
        Ok(self.reply[..n].to_vec())
    }

    fn key_status(&mut self, key: KeyId) -> Result<KeyStatus, Refusal> {
        self.call(KEY_STATUS, &[key]).and_then(|bytes| KeyStatus::read(&bytes).ok_or(Refusal::BadFrame))
    }

    fn nonce(&mut self) -> [u8; 32] {
        self.call(wire::NONCE, &[]).expect("a nonce").try_into().expect("32 bytes")
    }

    fn admin_act_at(&mut self, act: &Act, signed_at: u64) -> Result<(), Refusal> {
        let nonce = self.nonce();
        let board_id = match self.signer().parts().store.identity() {
            Some(identity) => identity.board_id,
            None => [0; 32],
        };
        let mut buf = [0u8; MAX_PAYLOAD];
        let mut w = Writer::new(&mut buf);
        wire::Admin::write_signed(&nonce, &board_id, signed_at, act, &mut w).expect("fits");
        w.put(AUTH).expect("fits");
        let len = w.len;
        self.call(ADMIN, &buf[..len]).map(|_| ())
    }

    fn admin_act(&mut self, act: &Act) -> Result<(), Refusal> {
        self.admin_act_at(act, 10)
    }

    fn begin_at(&mut self, key: KeyId, kind: u8, body: &[u8], e: u32) -> Result<Reply, Refusal> {
        let begin = Begin { key, kind, leaf: self.tree.leaf(e - GENERAL_START), path: self.tree.path(e - GENERAL_START), body };
        let mut buf = [0u8; MAX_PAYLOAD];
        let mut w = Writer::new(&mut buf);
        begin.write(&mut w).expect("fits");
        let len = w.len;
        self.call(BEGIN, &buf[..len]).map(|b| parse_reply(&b))
    }

    fn finish(&mut self, key: KeyId, e: u32, m: &Message, c: u32) -> Result<Reply, Refusal> {
        let mut buf = vec![0u8; MAX_PAYLOAD];
        let mut w = Writer::new(&mut buf);
        Finish { key, e, m: *m, c }.write(&mut w).expect("fits");
        let len = w.len;
        buf.truncate(len);
        self.call(FINISH, &buf[..len]).map(|b| parse_reply(&b))
    }

    fn grind(&self, e: u32, m: &Message, r0: &Node) -> u32 {
        grind(&self.tree.pubkey(), m, e, r0)
    }

    fn note(&mut self, e: u32, m: Message) {
        self.opened.push((e, m));
    }

    fn sign(&mut self, kind: u8, body: &[u8]) -> (u32, Message, [u8; SIG_LEN]) {
        let e = self.key_status(0).expect("key 0").next_leaf;
        let Reply::Begun(begun) = self.begin_at(0, kind, body, e).unwrap_or_else(|r| panic!("kind {kind} leaf {e}: {r:?}")) else { panic!("not begun") };
        self.note(begun.e, begun.m);
        let signature = self.complete(&begun);
        (begun.e, begun.m, signature)
    }

    /// Finishes a Begin's answer; the signature verifies.
    fn complete(&mut self, begun: &Begun) -> [u8; SIG_LEN] {
        let c = self.grind(begun.e, &begun.m, &begun.r0);
        let Reply::Signed { signature } = self.finish(0, begun.e, &begun.m, c).expect("signed") else { panic!("not signed") };
        assert!(self.tree.verifies(&begun.m, &signature));
        signature
    }

    fn provision(&mut self) {
        self.admin_act(&Act::Provision { board_id: BOARD, admin_hash: ADMIN_HASH, genesis: genesis() }).expect("provisioned");
    }

    fn import(&mut self, key: KeyId, cold: bool, ceiling: u64, fee: Option<Fee>) {
        let act = Act::ImportTestKey {
            key,
            b: B,
            range: RANGE,
            pubkey: self.tree.pubkey(),
            vrf_root: vrf_root(&vrf_seed(key)),
            seed: self.tree.seed,
            vrf_seed: vrf_seed(key),
            network: NETWORK,
            path: self.tree.path(0),
            ceiling,
            fee,
            cold,
        };
        self.admin_act(&act).expect("imported");
    }

    fn s_in(&mut self) -> u64 {
        self.key_status(0).expect("key 0").s_in
    }
}

fn duties(s: u64) -> [(u8, Vec<u8>); 5] {
    let att = [s / 32, s / 32 + 1];
    [
        (0, body(&att, s as u8)),
        (1, body(&[s], s as u8)),
        (2, body(&[s], s as u8)),
        (3, body(&[s], s as u8)),
        (4, envelope_body(s, s as u8, 1, false)),
    ]
}

fn check_leaves(opened: &[(u32, Message)]) {
    for (e, m) in opened {
        assert!(opened.iter().all(|(leaf, msg)| leaf != e || msg == m), "leaf {e} opened for two messages");
    }
}

fn same_status(host: &mut Host, before: KeyStatus) {
    assert_eq!(host.key_status(0).expect("key 0"), before);
}

#[test]
fn the_real_signer_on_the_real_store() {
    let mut host = Host::fresh();
    host.provision();
    host.import(0, false, 20, Some(Fee { address: FEE, at: 1 }));
    let first_status = host.key_status(0).expect("key 0");
    assert_eq!((first_status.phase, first_status.next_leaf, first_status.ceiling), (Phase::Active as u8, RANGE.lo, 20));

    let mut first_m = None;
    let mut block_m = None;
    let mut last_e = RANGE.lo;
    for (kind, body) in duties(320) {
        let (e, m, _) = host.sign(kind, &body);
        assert_eq!(e, last_e, "kind {kind}");
        last_e += 1;
        if first_m.is_none() {
            first_m = Some((kind, body.clone(), m));
        }
        if kind == 1 {
            block_m = Some((body, m));
        }
    }
    let before = host.key_status(0).expect("key 0");
    host.restart();
    same_status(&mut host, before);
    let (kind, first_body, m) = first_m.expect("a first message");
    let (e, again, _) = host.sign(kind, &first_body);
    assert_eq!(again, m, "the same message");
    assert_eq!(e, last_e, "a new leaf: §7.5 after a restart, §6.3 used is used");
    let (block_body, block_message) = block_m.expect("a block");
    let (e, again, _) = host.sign(1, &block_body);
    assert_eq!(again, block_message, "the same block Begin after a restart");
    assert_eq!(e, last_e + 1, "a new leaf for the same block");
    let other = body(&[320], 2);
    let e = host.key_status(0).expect("key 0").next_leaf;
    assert_eq!(code(host.begin_at(0, 1, &other, e)), Refusal::Slashable, "another block is a new message for a used slot");
    let life_opened = host.opened.clone();

    // The sleeping copy.
    let mut host = Host::fresh();
    host.provision();
    host.import(0, true, 0, Some(Fee { address: FEE, at: 1 }));
    assert_eq!(host.key_status(0).expect("key 0").phase, Phase::Cold as u8);
    assert_eq!(code(host.begin_at(0, 0, &body(&[10, 11], 1), RANGE.lo)), Refusal::KeyInactive);
    let s_in = host.s_in();
    host.admin_act(&Act::Recover { key: 0, s_in, c_max: 5, fee: None }).expect("recovered");
    assert_eq!(host.key_status(0).expect("key 0").ceiling, 0, "Recover gives no ceiling");
    let s_in = host.s_in();
    let mut entries = [None; K_MAX];
    entries[0] = Some(Extension { s_in, epoch: 20 });
    host.admin_act(&Act::Extend { entries }).expect("extended");
    assert_eq!(code(host.begin_at(0, 0, &body(&[5, 6], 1), RANGE.lo)), Refusal::Slashable, "below the floor");
    let (e, _, _) = host.sign(0, &body(&[6, 7], 1));
    assert_eq!(e, RANGE.lo);
    let before = host.key_status(0).expect("key 0");
    host.restart();
    same_status(&mut host, before);
    assert_eq!(code(host.begin_at(0, 0, &body(&[5, 6], 2), RANGE.lo + 1)), Refusal::Slashable);
    let (e, _, _) = host.sign(0, &body(&[6, 8], 2));
    assert_eq!(e, RANGE.lo + 1);
    let sleeping_opened = host.opened.clone();

    // Admin acts, each followed by a restart and one duty that shows its effect.
    let mut host = Host::fresh();
    host.provision();
    host.import(0, false, 10, Some(Fee { address: FEE, at: 1 }));
    assert_eq!(code(host.begin_at(0, 0, &body(&[11, 12], 1), RANGE.lo)), Refusal::AboveCeiling);
    let s_in = host.s_in();
    let mut entries = [None; K_MAX];
    entries[0] = Some(Extension { s_in, epoch: 21 });
    host.admin_act(&Act::Extend { entries }).expect("extended");
    let before = host.key_status(0).expect("key 0");
    host.restart();
    same_status(&mut host, before);
    host.sign(0, &body(&[11, 12], 1));

    // Slot 352 is epoch 11, at the source mark the attestation just set.
    host.sign(2, &body(&[352], 1));
    host.admin_act_at(&Act::SetFee { key: 0, s_in, address: OTHER }, 11).expect("fee set");
    let before = host.key_status(0).expect("key 0");
    host.restart();
    same_status(&mut host, before);
    let next = host.key_status(0).expect("key 0").next_leaf;
    assert_eq!(code(host.begin_at(0, 2, &body(&[353], 2), next)), Refusal::WrongFee);
    let mut pref = body(&[353], 2);
    let last = pref.len() - 1;
    pref[last] = 0xEE;
    host.sign(2, &pref);

    host.sign(0, &body(&[12, 13], 3));
    host.admin_act(&Act::Raise { key: 0, s_in, epoch: 20 }).expect("raised");
    let before = host.key_status(0).expect("key 0");
    host.restart();
    same_status(&mut host, before);
    let next = host.key_status(0).expect("key 0").next_leaf;
    assert_eq!(code(host.begin_at(0, 0, &body(&[12, 14], 4), next)), Refusal::Slashable);
    host.sign(0, &body(&[20, 21], 4));

    let hash = {
        let pk = host.tree.pubkey();
        let mut hash = [0u8; 32];
        keccak256::shake256(&[&pk.p, &pk.root], &mut hash);
        hash
    };
    host.admin_act(&Act::Release { pubkey_hash: hash, s_in }).expect("released");
    host.restart();
    assert_eq!(code(host.key_status(0)), Refusal::UnknownKey);
    assert_eq!(code(host.begin_at(0, 0, &body(&[21, 22], 5), next + 1)), Refusal::UnknownKey);
    let admin_opened = host.opened.clone();

    // Freeze by F wrong counters, still frozen after a restart, then Unfreeze.
    let mut host = Host::fresh();
    host.provision();
    host.import(0, false, 20, Some(Fee { address: FEE, at: 1 }));
    for n in 1..=F {
        let e = host.key_status(0).expect("key 0").next_leaf;
        let Reply::Begun(begun) = host.begin_at(0, 0, &body(&[10, 10 + u64::from(n)], n as u8), e).expect("begun") else { panic!("not begun") };
        host.note(begun.e, begun.m);
        let c = host.grind(begun.e, &begun.m, &begun.r0);
        let bad = if c > 0 { c - 1 } else { c + 1 };
        assert_eq!(code(host.finish(0, begun.e, &begun.m, bad)), Refusal::BadCounter);
    }
    assert_eq!(host.key_status(0).expect("key 0").phase, Phase::FrozenAnomaly as u8);
    let next = host.key_status(0).expect("key 0").next_leaf;
    assert_eq!(code(host.begin_at(0, 0, &body(&[10, 20], 1), next)), Refusal::KeyFrozen);
    let before = host.key_status(0).expect("key 0");
    host.restart();
    same_status(&mut host, before);
    assert_eq!(code(host.begin_at(0, 0, &body(&[10, 20], 1), next)), Refusal::KeyFrozen);
    host.admin_act(&Act::Unfreeze { key: 0 }).expect("unfrozen");
    host.sign(0, &body(&[10, 20], 1));
    let freeze_opened = host.opened.clone();

    // A cut Begin at every write step of that Begin. After each restart the entry is there and the same message
    // finishes, or it isn't and a new Begin succeeds. Then another message signs, on another leaf.
    // What the board answered before the power went is in the record. The tick stands past the wait after a cut
    // (§6.5), so no answer here is `Busy`.
    let mut host = Host::fresh();
    host.provision();
    host.import(0, false, 20, Some(Fee { address: FEE, at: 1 }));
    let first = body(&[10, 11], 1);
    let (mut kept, mut lost) = (0, 0);
    let mut on_bump = Vec::new();
    let snap = host.world.borrow().snap();
    let start = host.world.borrow().steps;
    let mut n = 1u64;
    loop {
        assert!(n < 400, "the Begin never finished");
        host.world.borrow_mut().restore(snap.clone());
        host.opened.clear();
        host.restart();
        {
            let mut w = host.world.borrow_mut();
            (w.cut_at, w.cut_on_bump) = (Some(start + n), false);
        }
        let e = host.key_status(0).expect("key 0").next_leaf;
        let begun = host.begin_at(0, 0, &first, e);
        let (cut, bump, counter) = {
            let w = host.world.borrow();
            (w.dead, w.cut_on_bump, w.counter)
        };
        host.restart();
        if !cut {
            let Reply::Begun(b) = begun.expect("begun") else { panic!("not begun") };
            host.note(b.e, b.m);
            break;
        }
        let answered = begun.ok().map(|reply| if let Reply::Begun(b) = reply { b } else { panic!("not begun") });
        let status = host.key_status(0).expect("key 0");
        let entry = host.signer().parts().store.key(0).expect("key 0").in_flight;
        assert_eq!(status.open, entry.map(|f| f.e));
        if let Some(b) = answered {
            assert_eq!(entry.map(|f| (f.e, f.m, f.r0)), Some((b.e, b.m, Some(b.r0))), "step {n}: R0 went out, its entry stands");
        }
        // Power lost between the record and the counter's step: the restart finishes that one step, and the leaf stays
        // with the recorded message. The same message gets it again (below); another one never does, here on the same
        // board before it goes on.
        if bump {
            let f = entry.expect("the record was written before the counter's step");
            assert_eq!((f.e, f.stage, host.world.borrow().counter), (e, Stage::Open, counter + 1), "step {n}: the counter's step is finished");
            on_bump.push(f.r0.is_some());
            let kept = host.world.borrow().snap();
            let Reply::Begun(other) = host.begin_at(0, 0, &body(&[11, 12], 2), status.next_leaf).expect("another message begins") else { panic!("not begun") };
            assert_ne!(other.e, f.e, "step {n}: another message on the recorded leaf");
            let after = host.key_status(0).expect("key 0");
            assert!(after.next_leaf > f.e && after.open != Some(f.e), "step {n}: the recorded leaf is burnt");
            assert_eq!(code(host.finish(0, f.e, &f.m, 0)), Refusal::NoOpenEntry, "step {n}: the recorded leaf can't finish");
            host.world.borrow_mut().restore(kept);
            host.restart();
        }
        *(if entry.is_some() { &mut kept } else { &mut lost }) += 1;
        let Reply::Begun(b) = host.begin_at(0, 0, &first, status.open.unwrap_or(status.next_leaf)).expect("the same message begins") else { panic!("not begun") };
        if let Some(f) = entry {
            assert_eq!((b.e, b.m), (f.e, f.m), "step {n}: the entry's leaf and message");
            assert!(f.r0.is_none_or(|r0| r0 == b.r0), "step {n}: the entry's R0");
        }
        host.note(b.e, b.m);
        host.complete(&b);
        host.sign(0, &body(&[11, 12], 2));
        check_leaves(&host.opened);
        n += 1;
    }
    // Begin commits twice, first the leaf and the message, then R0: both cuts were made.
    assert_eq!(on_bump, [false, true], "cuts on the counter's step");
    assert!(kept > 0 && lost > 0, "cuts with the entry {kept}, without it {lost}");
    check_leaves(&life_opened);
    check_leaves(&sleeping_opened);
    check_leaves(&admin_opened);
    check_leaves(&freeze_opened);
}

/// A cut at every write step of a second block's Begin: afterwards either both old values stand, or the new block's
/// `M` with no envelope, never a mix.
#[test]
fn a_cut_in_a_second_blocks_begin_never_mixes_block_and_envelope() {
    let mut host = Host::fresh();
    host.provision();
    host.import(0, false, 20, Some(Fee { address: FEE, at: 1 }));
    let (_, old_block, _) = host.sign(1, &body(&[320], 1));
    let (_, old_env, _) = host.sign(4, &envelope_body(320, 1, 1, false));
    let snap = host.world.borrow().snap();
    let start = host.world.borrow().steps;
    let second = body(&[321], 2);
    let mut n = 1u64;
    loop {
        assert!(n < 400, "the Begin never finished");
        host.world.borrow_mut().restore(snap.clone());
        host.restart();
        {
            let mut w = host.world.borrow_mut();
            (w.cut_at, w.cut_on_bump) = (Some(start + n), false);
        }
        let e = host.key_status(0).expect("key 0").next_leaf;
        let begun = host.begin_at(0, 1, &second, e);
        let cut = host.world.borrow().dead;
        host.restart();
        let rec = host.signer().parts().store.key(0).expect("key 0");
        let (block, env) = (rec.last_m[1], rec.last_m[4]);
        let old = block == Some(old_block) && env == Some(old_env);
        let fresh = block.is_some() && block != Some(old_block) && env.is_none();
        assert!(old || fresh, "step {n}: block {block:?} envelope {env:?}");
        if !cut {
            let Reply::Begun(_) = begun.expect("begun") else { panic!("not begun") };
            break;
        }
        n += 1;
    }
}

/// A cut at every write step of the envelope's Begin: after the restart the other envelope is tried first
/// (`WrongBlock` when `last_m[4]` is there, `Begun` when it isn't); then the same envelope begins and completes.
#[test]
fn a_cut_in_an_envelopes_begin_keeps_the_same_envelope_and_refuses_another_when_committed() {
    let mut host = Host::fresh();
    host.provision();
    host.import(0, false, 20, Some(Fee { address: FEE, at: 1 }));
    host.sign(1, &body(&[320], 1));
    let snap = host.world.borrow().snap();
    let start = host.world.borrow().steps;
    let same = envelope_body(320, 1, 1, false);
    let other = envelope_body(320, 1, 2, false);
    let (mut saw_committed, mut saw_open) = (false, false);
    let mut n = 1u64;
    loop {
        assert!(n < 400, "the Begin never finished");
        host.world.borrow_mut().restore(snap.clone());
        host.restart();
        {
            let mut w = host.world.borrow_mut();
            (w.cut_at, w.cut_on_bump) = (Some(start + n), false);
        }
        let e = host.key_status(0).expect("key 0").next_leaf;
        let begun = host.begin_at(0, 4, &same, e);
        let cut = host.world.borrow().dead;
        host.restart();
        let rec = host.signer().parts().store.key(0).expect("key 0");
        let committed = rec.last_m[4].is_some();
        // The block's own entry is finished, so an open one is the envelope's: its place is taken from the first commit on.
        let open = rec.in_flight.is_some_and(|f| f.stage == Stage::Open);
        assert_eq!(committed, open, "step {n}: the entry and last_m[4] come in one write");
        assert!(committed || begun.is_err(), "step {n}: Begin answered, so it stands");
        if committed { saw_committed = true; } else { saw_open = true; }
        let after = host.world.borrow().snap();
        let status = host.key_status(0).expect("key 0");
        let leaf = status.open.unwrap_or(status.next_leaf);
        if committed {
            assert_eq!(code(host.begin_at(0, 4, &other, leaf)), Refusal::WrongBlock, "step {n}: another envelope");
        } else {
            let Reply::Begun(_) = host.begin_at(0, 4, &other, leaf).expect("another envelope begins") else { panic!("not begun") };
        }
        host.world.borrow_mut().restore(after);
        host.restart();
        let status = host.key_status(0).expect("key 0");
        let Reply::Begun(b) = host.begin_at(0, 4, &same, status.open.unwrap_or(status.next_leaf)).expect("the same envelope") else { panic!("not begun") };
        host.complete(&b);
        if !cut {
            let Reply::Begun(_) = begun.expect("begun") else { panic!("not begun") };
            break;
        }
        n += 1;
    }
    assert!(saw_committed && saw_open, "cuts with last_m[4] {saw_committed}, without it {saw_open}");
}

fn before_fork_genesis() -> ForkEntry {
    ForkEntry { pq: false, ..genesis() }
}

fn pop_act(host: &mut Host, bls: [u8; 48]) -> Act {
    let rec = *host.signer().parts().store.key(0).expect("key 0");
    let m = IzarDuties.pop_message(NETWORK.chain_id, &bls, &host.tree.pubkey());
    let history = &rec.occasional[..usize::from(rec.occasional_len)];
    let e = IzarDuties.occasional_leaf(&m, history).expect("a leaf");
    Act::Pop { key: 0, s_in: host.s_in(), chain_id: NETWORK.chain_id, bls, leaf: host.tree.low_leaf(e), path: host.tree.low_path(e) }
}

/// Another BLS key whose leaf under an empty history is `first_e`, and whose next leaf given `[first_e]` lies in the block.
fn other_bls_same_empty_leaf(pubkey: &solo_api::PublicKey, first_e: u32, skip: [u8; 48]) -> [u8; 48] {
    for n in 0..2_000_000u32 {
        let mut bls = [0u8; 48];
        bls[44..].copy_from_slice(&n.to_be_bytes());
        if bls == skip {
            continue;
        }
        let m = IzarDuties.pop_message(NETWORK.chain_id, &bls, pubkey);
        if IzarDuties.occasional_leaf(&m, &[]) == Some(first_e)
            && IzarDuties.occasional_leaf(&m, &[first_e]).is_some_and(|e| e < TREE_LEAVES)
        {
            return bls;
        }
    }
    panic!("no other BLS key whose empty-history leaf is {first_e} with the next in the block");
}

fn pop_until(host: &mut Host) -> [u8; SIG_LEN] {
    for _ in 0..(Q / SLICE + 1) {
        let reply = host.call(POP, &[0]).expect("POP");
        if reply.first() == Some(&SIGNED) {
            return reply[1..].try_into().expect("2264 bytes");
        }
        assert_eq!(reply.first(), Some(&WORKING));
    }
    panic!("POP never signed");
}

fn ready_pop() -> Host {
    let mut host = Host::fresh();
    host.admin_act(&Act::Provision { board_id: BOARD, admin_hash: ADMIN_HASH, genesis: before_fork_genesis() }).expect("provisioned");
    host.import(0, false, 20, Some(Fee { address: FEE, at: 1 }));
    host
}

#[test]
fn a_cut_at_every_write_of_the_pop_order() {
    let mut host = ready_pop();
    let bls = bls_in_block(&host.tree.pubkey(), 2);
    let m = IzarDuties.pop_message(NETWORK.chain_id, &bls, &host.tree.pubkey());
    let first_e = IzarDuties.occasional_leaf(&m, &[]).expect("a leaf");
    let other = other_bls_same_empty_leaf(&host.tree.pubkey(), first_e, bls);
    let act = pop_act(&mut host, bls);
    let snap = host.world.borrow().snap();
    let start = host.world.borrow().steps;
    let mut n = 1u64;
    let mut opened: Vec<(u32, Message)> = Vec::new();
    let (mut kept, mut lost) = (0, 0);
    loop {
        assert!(n < 400, "the order never finished");
        host.world.borrow_mut().restore(snap.clone());
        host.restart();
        {
            let mut w = host.world.borrow_mut();
            (w.cut_at, w.cut_on_bump) = (Some(start + n), false);
        }
        let ordered = host.admin_act(&act);
        let cut = host.world.borrow().dead;
        host.restart();
        if !cut {
            ordered.expect("the order");
            break;
        }
        let rec = host.signer().parts().store.key(0).copied().expect("key 0");
        if rec.occasional_len == 0 {
            lost += 1;
            assert!(rec.in_flight.is_none() || rec.in_flight.is_some_and(|f| f.e >= GENERAL_START));
            host.admin_act(&act).expect("the same leaf again");
            let again = host.signer().parts().store.key(0).copied().expect("key 0");
            assert_eq!(again.occasional[0], first_e, "step {n}: nothing happened, the same leaf");
        } else {
            kept += 1;
            assert_eq!(rec.occasional_len, 1);
            opened.push((rec.occasional[0], rec.in_flight.expect("the entry").m));
            assert_eq!(code(host.call(POP, &[0])), Refusal::NoOpenEntry);
            let next = pop_act(&mut host, other);
            host.admin_act(&next).expect("the next leaf");
            let after = host.signer().parts().store.key(0).copied().expect("key 0");
            assert_eq!(after.occasional_len, 2);
            assert_ne!(after.occasional[1], after.occasional[0]);
            opened.push((after.occasional[1], after.in_flight.expect("the entry").m));
        }
        n += 1;
    }
    assert!(kept > 0 && lost > 0, "cuts with the leaf {kept}, without it {lost}");
    check_leaves(&opened);
}

#[test]
fn a_restart_in_mid_search_spends_the_leaf() {
    let mut host = ready_pop();
    let bls = bls_in_block(&host.tree.pubkey(), 2);
    let first = pop_act(&mut host, bls);
    host.admin_act(&first).expect("the order");
    let reply = host.call(POP, &[0]).expect("searching");
    assert_eq!(reply[0], WORKING);
    let e = host.signer().parts().store.key(0).unwrap().occasional[0];
    host.restart();
    assert_eq!(code(host.call(POP, &[0])), Refusal::NoOpenEntry);
    let next = pop_act(&mut host, bls);
    host.admin_act(&next).expect("the next leaf");
    let rec = host.signer().parts().store.key(0).unwrap();
    assert_eq!(rec.occasional_len, 2);
    assert_eq!(rec.occasional[0], e);
    assert_ne!(rec.occasional[1], e);
    let m = IzarDuties.pop_message(NETWORK.chain_id, &bls, &host.tree.pubkey());
    let sig = pop_until(&mut host);
    assert!(host.tree.verifies(&m, &sig));
}

#[test]
fn key_status_after_two_orders_shows_the_count_and_the_leaves() {
    let mut host = ready_pop();
    let a = bls_in_block(&host.tree.pubkey(), 1);
    let first = pop_act(&mut host, a);
    host.admin_act(&first).expect("first");
    let rec = host.signer().parts().store.key(0).copied().expect("key 0");
    let b = other_bls(&host.tree.pubkey(), &rec.occasional[..usize::from(rec.occasional_len)], a);
    let second = pop_act(&mut host, b);
    host.admin_act(&second).expect("second");
    let rec = host.signer().parts().store.key(0).copied().expect("key 0");
    let status = host.key_status(0).expect("key 0");
    assert_eq!(status.occasional_len, rec.occasional_len);
    assert_eq!(status.occasional, rec.occasional);
    assert_eq!(status.occasional_len, 2);
}

struct IzarPlatform;

impl Platform for IzarPlatform {
    type Store = SoloStore<Handle, Handle, Handle>;
    type Lean = Lean;
    type Duties = IzarDuties;
    type Vault = Vault;
    type Admin = AdminDouble;
    type Tick = TickDouble;
    type Entropy = EntropyDouble;
}

/// The real store, `IzarDuties`, and the same doubles as `Host` for the rest.
struct IzarHost {
    world: Rc<RefCell<World>>,
    signer: Option<Signer<IzarPlatform>>,
    lean: LeanHandle,
    vault: VaultHandle,
    tick: TickHandle,
    entropy: EntropyHandle,
    admin: AdminHandle,
    events: Events,
    tree: Tree,
    reply: [u8; MAX_REPLY],
}

impl IzarHost {
    fn fresh() -> Self {
        let world = Rc::new(RefCell::new(World::new()));
        let (tick, entropy, admin, vault, lean) = (TickHandle::default(), EntropyHandle::default(), AdminHandle::default(), VaultHandle::default(), LeanHandle::default());
        tick.set(T0);
        admin.accept(AUTH);
        let mut host = Self {
            world,
            signer: None,
            lean,
            vault,
            tick,
            entropy,
            admin,
            events: Events::default(),
            tree: Tree::new([1; 32]),
            reply: [0; MAX_REPLY],
        };
        host.open();
        host
    }

    fn open(&mut self) {
        let h = Handle(self.world.clone());
        let store = SoloStore::open(h.clone(), h.clone(), h, 2);
        self.signer = Some(Signer::new(Parts {
            store,
            lean: Lean::new(self.lean.clone(), self.events.clone()),
            duties: IzarDuties,
            vault: Vault::new(self.vault.clone(), self.events.clone()),
            admin: AdminDouble::new(self.admin.clone()),
            tick: TickDouble::new(self.tick.clone()),
            entropy: EntropyDouble::new(self.entropy.clone()),
        }));
    }

    fn restart(&mut self) {
        self.signer = None;
        self.world.borrow_mut().wake();
        self.open();
    }

    fn signer(&mut self) -> &mut Signer<IzarPlatform> {
        self.signer.as_mut().expect("a signer")
    }

    fn call(&mut self, cmd: u8, payload: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.reply = [0; MAX_REPLY];
        let n = self.signer.as_mut().expect("a signer").handle(cmd, payload, &mut self.reply)?;
        Ok(self.reply[..n].to_vec())
    }

    fn key_status(&mut self, key: KeyId) -> Result<KeyStatus, Refusal> {
        self.call(KEY_STATUS, &[key]).and_then(|bytes| KeyStatus::read(&bytes).ok_or(Refusal::BadFrame))
    }

    fn nonce(&mut self) -> [u8; 32] {
        self.call(wire::NONCE, &[]).expect("a nonce").try_into().expect("32 bytes")
    }

    fn admin_act(&mut self, act: &Act) -> Result<(), Refusal> {
        let nonce = self.nonce();
        let board_id = match self.signer().parts().store.identity() {
            Some(identity) => identity.board_id,
            None => [0; 32],
        };
        let mut buf = [0u8; MAX_PAYLOAD];
        let mut w = Writer::new(&mut buf);
        wire::Admin::write_signed(&nonce, &board_id, 10, act, &mut w).expect("fits");
        w.put(AUTH).expect("fits");
        let len = w.len;
        self.call(ADMIN, &buf[..len]).map(|_| ())
    }

    fn begin_at(&mut self, key: KeyId, kind: u8, body: &[u8], e: u32) -> Result<Reply, Refusal> {
        let begin = Begin { key, kind, leaf: self.tree.leaf(e - GENERAL_START), path: self.tree.path(e - GENERAL_START), body };
        let mut buf = [0u8; MAX_PAYLOAD];
        let mut w = Writer::new(&mut buf);
        begin.write(&mut w).expect("fits");
        let len = w.len;
        self.call(BEGIN, &buf[..len]).map(|b| parse_reply(&b))
    }

    fn finish_block(&mut self, key: KeyId, e: u32, m: &Message, c: u32) -> Result<([u8; SIG_LEN], VrfProof), Refusal> {
        let mut buf = vec![0u8; MAX_PAYLOAD];
        let mut w = Writer::new(&mut buf);
        Finish { key, e, m: *m, c }.write(&mut w).expect("fits");
        let len = w.len;
        buf.truncate(len);
        let bytes = self.call(FINISH, &buf[..len])?;
        let Some((&SIGNED, rest)) = bytes.split_first() else { panic!("not signed") };
        assert_eq!(rest.len(), SIG_LEN + REVEAL_LEN);
        let signature = rest[..SIG_LEN].try_into().expect("2264 bytes");
        let reveal = core::array::from_fn(|i| rest[SIG_LEN + 40 * i..SIG_LEN + 40 * i + 40].try_into().expect("40 bytes"));
        Ok((signature, reveal))
    }

    fn grind(&self, e: u32, m: &Message, r0: &Node) -> u32 {
        grind(&self.tree.pubkey(), m, e, r0)
    }
}

fn hex_bytes(s: &str) -> Vec<u8> {
    s.as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
}

fn hex_array<const L: usize>(s: &str) -> [u8; L] {
    hex_bytes(s).try_into().unwrap()
}

fn duty_proof(s: &str) -> VrfProof {
    let values: Vec<_> = hex_bytes(s).chunks(40).map(|c| c.try_into().unwrap()).collect();
    values.try_into().unwrap()
}

/// `IzarDuties` on the real store: the slot-333 block of `duty.txt`.
#[test]
fn a_real_block_from_duty_txt_begins_and_finishes() {
    let mut gvr = [0u8; 32];
    let mut vrf_seed = [0u8; 32];
    let mut forks = Vec::new();
    let mut body = Vec::new();
    let mut vrf_root = [0u8; 40];
    let mut reveal = [[0u8; 40]; 33];
    let mut message = [0u8; 40];
    for line in include_str!("../../duty/testdata/duty.txt").lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "GVR" => gvr = hex_array(f[1]),
            "VRF_SEED" => vrf_seed = hex_array(f[1]),
            "FORK" => forks.push(ForkEntry {
                epoch: f[1].parse().unwrap(),
                version: hex_array(f[2]),
                slot_ms: f[3].parse().unwrap(),
                slots_per_epoch: f[4].parse().unwrap(),
                pq: f[5] == "1",
            }),
            "DUTY" if f[1] == "1" && f[3].starts_with("4d01000000000000") => {
                body = hex_bytes(f[3]);
                vrf_root = hex_array(f[4]);
                reveal = duty_proof(f[5]);
                message = hex_array(f[6]);
            }
            _ => {}
        }
    }
    assert_eq!(body.len(), wire::BLOCK_BODY);
    assert_eq!(forks.len(), 4);

    let mut host = IzarHost::fresh();
    host.admin_act(&Act::Provision { board_id: BOARD, admin_hash: ADMIN_HASH, genesis: forks[0] }).expect("provisioned");
    let mut schedule = Schedule { entries: [None; MAX_FORKS] };
    schedule.entries[0] = Some(forks[0]);
    for (n, entry) in forks.iter().enumerate().skip(1) {
        let before = IzarDuties.schedule_hash(&schedule, n);
        host.admin_act(&Act::AddFork { entry: *entry, before }).expect("fork");
        schedule.entries[n] = Some(*entry);
    }
    let network = Network { genesis_validators_root: gvr, chain_id: 1, genesis_time: 0 };
    host.admin_act(&Act::ImportTestKey {
        key: 0,
        b: B,
        range: RANGE,
        pubkey: host.tree.pubkey(),
        vrf_root,
        seed: host.tree.seed,
        vrf_seed,
        network,
        path: host.tree.path(0),
        ceiling: 20,
        fee: None,
        cold: false,
    }).expect("imported");

    let e = host.key_status(0).expect("key 0").next_leaf;
    let Reply::Begun(begun) = host.begin_at(0, 1, &body, e).expect("begun") else { panic!("not begun") };
    assert_eq!(begun.m, message, "Begin gives the line's M");

    host.restart();
    let Reply::Begun(again) = host.begin_at(0, 1, &body, begun.e).expect("begun again") else { panic!("not begun") };
    assert_eq!((again.e, again.r0, again.m), (begun.e, begun.r0, begun.m));

    let mut other = body.clone();
    // Node 25 is the last of the 25 nodes.
    other[wire::BLOCK_BODY - 32] ^= 1;
    let before = {
        let w = host.world.borrow();
        (w.counter, w.steps, w.regs)
    };
    let status_before = host.key_status(0).expect("key 0");
    assert_eq!(host.begin_at(0, 1, &other, begun.e).err(), Some(Refusal::Slashable));
    let after = {
        let w = host.world.borrow();
        (w.counter, w.steps, w.regs)
    };
    assert_eq!(after, before, "writes nothing");
    assert_eq!(host.key_status(0).expect("key 0"), status_before, "the entry stays open");

    let c = host.grind(begun.e, &begun.m, &begun.r0);
    let (signature, got) = host.finish_block(0, begun.e, &begun.m, c).expect("signed");
    assert_eq!(got, reveal, "Finish gives the line's reveal");
    assert!(host.tree.verifies(&begun.m, &signature));
    let (again_sig, again_reveal) = host.finish_block(0, begun.e, &begun.m, c).expect("cached Finish");
    assert_eq!((again_sig, again_reveal), (signature, reveal));
}
