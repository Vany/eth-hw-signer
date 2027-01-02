//! `pq-import` against the real signer on the in-memory store.
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

#[path = "common/cheap.rs"]
mod cheap;
use cheap::cheap;
use hal::{Flash, FlashError, Geometry};
use hal_mem::MemFlash;
use solo_api::records::{ForkEntry, Schedule};
use solo_api::seams::{Anchor, Register, Retained, Store, Tick};
use solo_api::wire::{self, MAX_REPLY};
use solo_api::Refusal;
use solo_host::admin;
use solo_host::duty;
use solo_host::leaves::choose;
use solo_host::link::{Client, Port};
use solo_host::pqimport::{self, Args, Cut};
use solo_host::registry::Registry;
use solo_host::sign;
use solo_host::testkey::{Tree, Window};
use solo_duty::IzarDuties;
use solo_lean::LeanXmss;
use solo_signer::{Parts, Platform, Signer};
use solo_store::SoloStore;

const CHAIN: u64 = 31337;
const ROOT_HEX: &str = "40b01ce19033d84fab5efe59e917a0e108f11154ea01c30303310a59a091cf22";
const GENESIS: u64 = 1_700_000_000;
const NOW: u64 = GENESIS + 800;
const FEE: [u8; 20] = [0x11; 20];
const CEILING: u64 = 1_000_000;
const PASSWORD: &str = "solo TEST password\n";

fn root() -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&ROOT_HEX[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqi-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pqkeygen").join(name)
}

struct World {
    flash: MemFlash,
    regs: [u32; 4],
    counter: u32,
}

#[derive(Clone)]
struct Handle(Rc<RefCell<World>>);

impl Flash for Handle {
    fn geometry(&self) -> Geometry {
        self.0.borrow().flash.geometry()
    }
    fn read_word(&self, addr: usize) -> Result<[u8; 16], FlashError> {
        self.0.borrow().flash.read_word(addr)
    }
    fn program_word(&mut self, addr: usize, word: [u8; 16]) -> Result<(), FlashError> {
        self.0.borrow_mut().flash.program_word(addr, word)
    }
    fn erase_page(&mut self, page: usize) -> Result<(), FlashError> {
        self.0.borrow_mut().flash.erase_page(page)
    }
}

impl Anchor for Handle {
    fn read(&self) -> u32 {
        self.0.borrow().counter
    }
    fn bump(&mut self) -> u32 {
        let mut w = self.0.borrow_mut();
        w.counter += 1;
        w.counter
    }
}

impl Retained for Handle {
    fn get(&self, r: Register) -> u32 {
        self.0.borrow().regs[r as usize]
    }
    fn set(&mut self, r: Register, v: u32) {
        self.0.borrow_mut().regs[r as usize] = v;
    }
}

struct Clock(Instant);
impl Tick for Clock {
    fn now_ms(&self) -> u64 {
        self.0.elapsed().as_millis() as u64
    }
}

struct Rng(u8);
impl solo_api::seams::Entropy for Rng {
    fn random32(&mut self) -> Option<[u8; 32]> {
        self.0 = self.0.wrapping_add(1);
        Some([self.0; 32])
    }
}

/// The test admin: empty authorization. The test vault of the image.
struct TestAdmin;
impl solo_api::seams::AdminCheck for TestAdmin {
    fn verify(&self, _: &[u8; 32], _: &[u8], authorization: &[u8]) -> bool {
        authorization.is_empty()
    }
}

struct TestVault;
impl solo_api::seams::Vault for TestVault {
    fn seal(&mut self, which: solo_api::seams::Secret, pubkey: &solo_api::PublicKey, generation: u32, plain: &[u8; 32]) -> Option<solo_api::records::SealedSecret> {
        let mut key = [0u8; 32];
        keccak256::shake256(&[b"solo test vault, no protection", &[which as u8], &pubkey.p, &pubkey.root, &generation.to_be_bytes()], &mut key);
        let mut tag = [0u8; 32];
        keccak256::shake256(&[b"solo test tag", &key, plain], &mut tag);
        let mut sealed = [0u8; 64];
        for i in 0..32 {
            sealed[i] = plain[i] ^ key[i];
        }
        sealed[32..36].copy_from_slice(&generation.to_be_bytes());
        sealed[36..].copy_from_slice(&tag[..28]);
        Some(sealed)
    }
    fn open(&self, item: &solo_api::records::KeyItem, which: solo_api::seams::Secret, f: &mut dyn FnMut(&[u8; 32])) -> bool {
        let sealed = match which {
            solo_api::seams::Secret::Seed => &item.sealed_seed,
            solo_api::seams::Secret::Prf => &item.sealed_prf,
            solo_api::seams::Secret::Vrf => &item.sealed_vrf,
        };
        let generation = u32::from_be_bytes(sealed[32..36].try_into().unwrap());
        let mut key = [0u8; 32];
        keccak256::shake256(&[b"solo test vault, no protection", &[which as u8], &item.pubkey.p, &item.pubkey.root, &generation.to_be_bytes()], &mut key);
        let mut plain = [0u8; 32];
        for i in 0..32 {
            plain[i] = sealed[i] ^ key[i];
        }
        let mut tag = [0u8; 32];
        keccak256::shake256(&[b"solo test tag", &key, &plain], &mut tag);
        let ok = tag[..28] == sealed[36..];
        if ok {
            f(&plain);
        }
        ok
    }
}

struct BoardPlat;
impl Platform for BoardPlat {
    type Store = SoloStore<Handle, Handle, Handle>;
    type Lean = LeanXmss;
    type Duties = IzarDuties;
    type Vault = TestVault;
    type Admin = TestAdmin;
    type Tick = Clock;
    type Entropy = Rng;
}

struct Board {
    serial: &'static str,
    world: Rc<RefCell<World>>,
    signer: Signer<BoardPlat>,
    input: Vec<u8>,
    queue: VecDeque<u8>,
}

impl Board {
    fn new(serial: &'static str) -> Self {
        let world = Rc::new(RefCell::new(World { flash: MemFlash::with_geometry(8192, 64), regs: [0; 4], counter: 0 }));
        let h = Handle(world.clone());
        let signer = Signer::new(Parts {
            store: SoloStore::open(h.clone(), h.clone(), h, 0),
            lean: LeanXmss,
            duties: IzarDuties,
            vault: TestVault,
            admin: TestAdmin,
            tick: Clock(Instant::now()),
            entropy: Rng(1),
        });
        Self { serial, world, signer, input: Vec::new(), queue: VecDeque::new() }
    }

    fn info(&mut self) -> Vec<u8> {
        self.signer.clock();
        let store = &self.signer.parts().store;
        let state = store.state();
        let id = match (state, store.identity()) {
            (solo_api::seams::BoardState::AwaitProvisioning, _) | (_, None) => [0u8; 32],
            (_, Some(i)) => i.board_id,
        };
        let board_state = match state {
            solo_api::seams::BoardState::AwaitProvisioning => "await",
            solo_api::seams::BoardState::Ready => "ready",
            solo_api::seams::BoardState::Frozen(_) => "frozen",
            solo_api::seams::BoardState::Factory => "factory",
        };
        let text = format!(
            "board_id={}\nboard_state={board_state}\nfreeze=-\ncounter={}\nserial={}\nbuild=test\n",
            solo_host::hex(&id),
            self.world.borrow().counter,
            self.serial
        );
        text.into_bytes()
    }

    fn handle(&mut self, frame: &[u8]) -> Vec<u8> {
        let (cmd, payload) = (frame[0], &frame[3..]);
        let mut reply = [0u8; MAX_REPLY];
        let result = match cmd {
            wire::INFO if payload.is_empty() => Ok(self.info().len()),
            wire::INFO => Err(Refusal::BadRequest),
            _ => self.signer.handle(cmd, payload, &mut reply),
        };
        match result {
            Ok(_) if cmd == wire::INFO => frame_ok(&self.info()),
            Ok(n) => frame_ok(&reply[..n]),
            Err(r) => vec![r as u8, 0, 0],
        }
    }
}

fn frame_ok(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0, (payload.len() >> 8) as u8, payload.len() as u8];
    out.extend_from_slice(payload);
    out
}

#[derive(Clone)]
struct BoardPort(Rc<RefCell<Board>>);

impl Port for BoardPort {
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut board = self.0.borrow_mut();
        board.input.extend_from_slice(bytes);
        while board.input.len() >= 3 {
            let len = u16::from_be_bytes([board.input[1], board.input[2]]) as usize;
            if board.input.len() < 3 + len {
                break;
            }
            let frame: Vec<u8> = board.input.drain(..3 + len).collect();
            let reply = board.handle(&frame);
            board.queue.extend(reply);
        }
        Ok(())
    }
    fn read(&mut self, buf: &mut [u8], _within: Duration) -> io::Result<usize> {
        let mut board = self.0.borrow_mut();
        if board.queue.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(board.queue.len());
        for (out, byte) in buf.iter_mut().zip(board.queue.drain(..n)) {
            *out = byte;
        }
        Ok(n)
    }
}

const GENESIS_FORK: ForkEntry = ForkEntry { epoch: 0, version: [1, 0, 0, 0], slot_ms: 12_000, slots_per_epoch: 32, pq: true };

fn provisioned() -> (Rc<RefCell<Board>>, Client<BoardPort>) {
    provisioned_as("003D00294741501220383832")
}

/// The board id comes from the serial, so another serial is another board.
fn provisioned_as(serial: &'static str) -> (Rc<RefCell<Board>>, Client<BoardPort>) {
    let board = Rc::new(RefCell::new(Board::new(serial)));
    let mut client = Client::new(BoardPort(board.clone())).expect("INFO");
    admin::provision(&mut client, GENESIS_FORK).unwrap();
    (board, client)
}

struct Case {
    dir: PathBuf,
    keystore: PathBuf,
    protection: PathBuf,
    password: PathBuf,
    registry: PathBuf,
}

fn setup(tag: &str, kind: &str) -> Case {
    let dir = scratch(tag);
    let keystore = dir.join("keystore.json");
    let protection = dir.join("protection.json");
    fs::copy(fixture(&format!("pqkeygen-{kind}-keystore.json")), &keystore).unwrap();
    fs::copy(fixture(&format!("pqkeygen-{kind}-protection.json")), &protection).unwrap();
    let password = dir.join("password");
    fs::write(&password, PASSWORD).unwrap();
    Case { dir: dir.join("key"), keystore, protection, password, registry: dir.join("registry") }
}

fn args(case: &Case, new_registry: bool) -> Args {
    Args {
        key: 0,
        keystore: case.keystore.clone(),
        protection: case.protection.clone(),
        password_file: case.password.clone(),
        chain_id: CHAIN,
        genesis_root: root(),
        genesis_time: GENESIS,
        registry: case.registry.clone(),
        new_registry,
        dir: case.dir.clone(),
        ceiling: CEILING,
        fee: Some(FEE),
        trial_key: true,
        from_stopped_signer: false,
        window: solo_host::testkey::Window::default(),
    }
}

fn import(client: &mut Client<BoardPort>, case: &Case, new_registry: bool, now: u64, cut: Option<Cut>) -> Result<Vec<String>, String> {
    pqimport::run(client, &args(case, new_registry), now, cut).map_err(|e| e.to_string())
}

#[test]
fn epoch_now_on_two_entries() {
    let mut schedule = Schedule { entries: [None; solo_api::MAX_FORKS] };
    schedule.entries[0] = Some(ForkEntry { epoch: 0, version: [1, 0, 0, 0], slot_ms: 12_000, slots_per_epoch: 8, pq: true });
    schedule.entries[1] = Some(ForkEntry { epoch: 10, version: [2, 0, 0, 0], slot_ms: 12_000, slots_per_epoch: 16, pq: false });
    // first epoch: 12_000 * 8 = 96_000 ms = 96 s; second: 192 s.
    let g = 1_000;
    assert_eq!(pqimport::epoch_now(g - 1, g, &schedule).unwrap(), 0);
    assert_eq!(pqimport::epoch_now(g, g, &schedule).unwrap(), 0);
    assert_eq!(pqimport::epoch_now(g + 95, g, &schedule).unwrap(), 0);
    assert_eq!(pqimport::epoch_now(g + 96, g, &schedule).unwrap(), 1);
    assert_eq!(pqimport::epoch_now(g + 96 * 10, g, &schedule).unwrap(), 10);
    assert_eq!(pqimport::epoch_now(g + 96 * 10 + 191, g, &schedule).unwrap(), 10);
    assert_eq!(pqimport::epoch_now(g + 96 * 10 + 192, g, &schedule).unwrap(), 11);
}

#[test]
fn fresh_key() {
    let case = setup("fresh", "fresh");
    let (_board, mut client) = provisioned();
    let lines = import(&mut client, &case, true, NOW, None).expect("import");
    assert!(lines.iter().any(|l| l.contains("send the registration now")), "{lines:?}");
    let tree = Tree::open(&case.dir).unwrap();
    assert!(tree.from_keystore());
    let err = tree.import_act(0, 1, Some(9), None).err().unwrap().to_string();
    assert!(err.contains("pq-import"), "{err}");
    assert_eq!(tree.keystore_range().unwrap().lo, solo_api::GENERAL_START);
    let status = admin::key_status(&mut client, 0).unwrap();
    assert_eq!(status.ceiling, CEILING);
    assert_eq!(status.next_leaf, solo_api::GENERAL_START);
    assert_eq!(status.fee.map(|fee| fee.address), Some(FEE));
    // After recover, c_max is epoch_now + 1 = 3, so source 4 and target 5 are the first votes the marks allow.
    let body = solo_host::duty::attestation_body(5 * 32, 4, 5, &solo_host::duty::attestation_root(4, 5));
    sign::sign(&mut client, &tree, 0, 0, &body).expect("attest");
    let root = solo_host::duty::slot_root(1, 5 * 32);
    let (old_mix, nodes) = solo_host::duty::made_up_mix_and_nodes(&root);
    let block = solo_host::duty::block_body(5 * 32, &root, &old_mix, &nodes, &tree.upper(5 * 32).unwrap());
    let (_signed, written) = solo_host::duty::sign_block(&mut client, &tree, 0, &block).expect("block");
    written.expect("last-block.bin");
}

fn with_duties(case: &Case) {
    let text = fs::read_to_string(&case.protection).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
    v["data"][0]["used_leaf_ranges"] = serde_json::json!([{ "first": "40000", "last": "40010" }]);
    v["data"][0]["signed_attestations"] = serde_json::json!([{ "source_epoch": "4", "target_epoch": "5" }]);
    v["data"][0]["signed_blocks"] = serde_json::json!([{ "slot": "200" }]);
    fs::write(&case.protection, serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

#[test]
fn duties_need_the_flag_then_marks_and_the_board_refuse_the_old_target() {
    let case = setup("duties", "fresh");
    with_duties(&case);
    let (_board, mut client) = provisioned();
    let err = import(&mut client, &case, true, NOW, None).unwrap_err();
    assert!(err.contains("--from-stopped-signer"), "{err}");
    let mut a = args(&case, true);
    a.from_stopped_signer = true;
    pqimport::run(&mut client, &a, NOW, None).expect("import with flag");
    let tree = Tree::open(&case.dir).unwrap();
    assert!(tree.keystore_range().unwrap().lo > 40010);
    let status = admin::key_status(&mut client, 0).unwrap();
    // Slot 200 is epoch 6, above the votes and the clock.
    assert_eq!((status.marks.att_source_min, status.marks.att_target_next), (7, 8));
    let body = solo_host::duty::attestation_body(5 * 32, 4, 5, &solo_host::duty::attestation_root(4, 5));
    let err = sign::sign(&mut client, &tree, 0, 0, &body).err().unwrap().to_string();
    assert!(err.contains("Slashable") || err.to_lowercase().contains("slash"), "{err}");
}

/// The same key again: with the same registry on this board and on another one, and with a new registry on another
/// board, where only the changed file is left to say no.
#[test]
fn a_second_import_is_refused_three_ways() {
    let case = setup("second", "fresh");
    let (_board, mut client) = provisioned();
    import(&mut client, &case, true, NOW, None).unwrap();
    let err = import(&mut client, &case, false, NOW, None).unwrap_err();
    assert!(err.contains("already has its ceiling"), "{err}");

    let (_other, mut other) = provisioned_as("another serial");
    let err = import(&mut other, &case, false, NOW, None).unwrap_err();
    assert!(err.contains("another board"), "{err}");

    let mut a = args(&case, true);
    a.registry = case.registry.with_extension("new");
    a.dir = case.dir.with_extension("new");
    let err = pqimport::run(&mut client, &a, NOW, None).err().unwrap().to_string();
    assert!(err.contains("the registry doesn't know it"), "{err}");
    for word in [false, true] {
        a.from_stopped_signer = word;
        let err = pqimport::run(&mut other, &a, NOW, None).err().unwrap().to_string();
        assert!(err.contains("fewer than 1024 leaves"), "{err}");
    }
}

/// After the key arrived, a board that was wiped refuses it for good, and one whose chip was erased, so that it knows
/// nothing, is refused by the registry.
#[test]
fn a_wiped_and_an_erased_board_do_not_get_the_key_again() {
    let case = setup("erase", "fresh");
    let (_board, mut client) = provisioned();
    assert_eq!(import(&mut client, &case, true, NOW, Some(Cut::AfterArrived)).unwrap_err(), "cut");
    admin::send(&mut client, &admin::wipe_act()).unwrap();
    admin::provision(&mut client, GENESIS_FORK).unwrap();
    let err = import(&mut client, &case, false, NOW, None).unwrap_err();
    assert!(err.contains("held this key once"), "{err}");
    let (_blank, mut blank) = provisioned();
    let err = import(&mut blank, &case, false, NOW, None).unwrap_err();
    assert!(err.contains("erased after it took the key"), "{err}");
}

/// Leaves another signer used after the import began lie in the chosen range: the rerun stops.
#[test]
fn a_file_that_grew_since_the_first_run_is_refused() {
    let case = setup("grew", "fresh");
    let (_board, mut client) = provisioned();
    assert_eq!(import(&mut client, &case, true, NOW, Some(Cut::AfterRegistry)).unwrap_err(), "cut");
    let mut v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&case.protection).unwrap()).unwrap();
    v["data"][0]["used_leaf_ranges"] = serde_json::json!([{ "first": "1048580", "last": "1048580" }]);
    fs::write(&case.protection, v.to_string()).unwrap();
    let mut a = args(&case, false);
    a.from_stopped_signer = true;
    let err = pqimport::run(&mut client, &a, NOW, None).err().unwrap().to_string();
    assert!(err.contains("another signer or another import"), "{err}");
}

/// The same command again and again on one board, each time stopped one stage later: every stage is resumed from, and
/// until the last one the key signs nothing. Once it has its ceiling the command is refused.
#[test]
fn cuts_then_the_same_command() {
    let case = setup("cuts", "registered");
    let (_board, mut client) = provisioned();
    let cuts = [Cut::AfterRegistry, Cut::AfterTrees, Cut::AfterProtection, Cut::AfterKeyTxt, Cut::AfterImport, Cut::AfterArrived, Cut::AfterRecover, Cut::AfterExtend];
    for (i, cut) in cuts.into_iter().enumerate() {
        assert_eq!(import(&mut client, &case, i == 0, NOW, Some(cut)).unwrap_err(), "cut", "{cut:?}");
        let ceiling = admin::key_status(&mut client, 0).map_or(0, |status| status.ceiling);
        assert_eq!(ceiling, if cut == Cut::AfterExtend { CEILING } else { 0 }, "{cut:?}");
    }
    let err = import(&mut client, &case, false, NOW, None).unwrap_err();
    assert!(err.contains("already has its ceiling"), "{err}");
    let status = admin::key_status(&mut client, 0).unwrap();
    // 800 s after genesis is epoch 2; the old signer may have been one ahead.
    assert_eq!((status.marks.att_source_min, status.marks.att_target_next, status.next_leaf), (4, 5, 1 << 20));
    let listed = fs::read_to_string(&case.protection).unwrap();
    assert!(listed.contains("17968") && listed.matches("\"first\"").count() == 2, "{listed}");
}

#[test]
fn rerun_an_epoch_later_raises_the_marks() {
    let case = setup("later", "fresh");
    let (_board, mut client) = provisioned();
    let marks = |client: &mut Client<BoardPort>| {
        let status = admin::key_status(client, 0).unwrap();
        (status.marks.att_source_min, status.marks.att_target_next, status.ceiling)
    };
    assert_eq!(import(&mut client, &case, true, NOW, Some(Cut::AfterRecover)).unwrap_err(), "cut");
    assert_eq!(marks(&mut client), (4, 5, 0));
    // An epoch is 384 s.
    assert_eq!(import(&mut client, &case, false, NOW + 384, Some(Cut::AfterRaise)).unwrap_err(), "cut");
    assert_eq!(marks(&mut client), (5, 6, 0));
    let mut a = args(&case, false);
    a.fee = Some([0x22; 20]);
    // The board takes a new address only from a later second than the last one's: wait for it, a second at most.
    let set_at = admin::key_status(&mut client, 0).unwrap().fee.unwrap().at;
    while admin::signed_at() <= set_at {
        std::thread::sleep(Duration::from_millis(50));
    }
    pqimport::run(&mut client, &a, NOW + 384, None).unwrap();
    assert_eq!(marks(&mut client), (5, 6, CEILING));
    assert_eq!(admin::key_status(&mut client, 0).unwrap().fee.map(|fee| fee.address), Some([0x22; 20]), "the address of the last run");
}

/// Two boards, each with its own registry, and one protection file: whoever writes its leaves there first has them.
/// The other one's import began earlier and chose the same leaves.
#[test]
fn of_two_imports_that_chose_the_same_leaves_one_is_refused() {
    let case = setup("race", "fresh");
    let (_first, mut first) = provisioned();
    assert_eq!(import(&mut first, &case, true, NOW, Some(Cut::AfterRegistry)).unwrap_err(), "cut");
    let (_second, mut second) = provisioned_as("another serial");
    let mut a = args(&case, true);
    a.registry = case.registry.with_extension("second");
    a.dir = case.dir.with_extension("second");
    pqimport::run(&mut second, &a, NOW, None).unwrap();
    for word in [false, true] {
        let mut a = args(&case, false);
        a.from_stopped_signer = word;
        let err = pqimport::run(&mut first, &a, NOW, None).err().unwrap().to_string();
        assert!(err.contains("another import has taken them"), "{err}");
    }
}

/// The same on one board: the first import is cut, a second one with another registry finishes, and the chip is erased.
/// The board's id comes from its serial and stays, so only the import's own number tells whose leaves the file lists.
#[test]
fn an_import_cut_before_another_on_the_same_board_does_not_go_on_after_an_erase() {
    let case = setup("same-board", "fresh");
    let (_board, mut client) = provisioned();
    assert_eq!(import(&mut client, &case, true, NOW, Some(Cut::AfterRegistry)).unwrap_err(), "cut");
    let mut a = args(&case, true);
    a.registry = case.registry.with_extension("second");
    a.dir = case.dir.with_extension("second");
    pqimport::run(&mut client, &a, NOW, None).unwrap();
    let (_erased, mut erased) = provisioned();
    let mut a = args(&case, false);
    a.from_stopped_signer = true;
    let err = pqimport::run(&mut erased, &a, NOW, None).err().unwrap().to_string();
    assert!(err.contains("another import has taken them"), "{err}");
}

/// A keystore whose checksum holds, but whose key isn't the seed's, or isn't one this command takes.
#[test]
fn a_keystore_that_does_not_fit_its_seed_is_refused() {
    let case = setup("unfit", "fresh");
    let text = fs::read_to_string(&case.keystore).unwrap();
    let account = *solo_host::keystore::parse(&text).unwrap().open(PASSWORD.trim_end()).unwrap().account_seed;
    let flip = |v: &mut serde_json::Value, name: &str, at: usize| {
        let mut hex = v[name].as_str().unwrap().to_string();
        let digit = if &hex[at..=at] == "0" { "1" } else { "0" };
        hex.replace_range(at..=at, digit);
        v[name] = hex.into();
    };
    let (_board, mut client) = provisioned();
    let mut refused = |tweak: &dyn Fn(&mut serde_json::Value)| {
        fs::write(&case.keystore, cheap(&text, account, PASSWORD.trim_end(), |v| tweak(v))).unwrap();
        // The file has to list the key the keystore names.
        let pubkey = serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&case.keystore).unwrap()).unwrap()["pubkey"].clone();
        let mut list: serde_json::Value = serde_json::from_str(&fs::read_to_string(fixture("pqkeygen-fresh-protection.json")).unwrap()).unwrap();
        list["data"][0]["pubkey"] = format!("0x{}", pubkey.as_str().unwrap()).into();
        fs::write(&case.protection, list.to_string()).unwrap();
        let _ = (fs::remove_file(&case.registry), fs::remove_dir_all(&case.dir));
        let err = import(&mut client, &case, true, NOW, None).unwrap_err();
        assert!(admin::key_status(&mut client, 0).is_err(), "nothing reached the board: {err}");
        err
    };
    for (what, err) in [
        ("public parameter", refused(&|v| flip(v, "pubkey", 0))),
        ("public key isn't", refused(&|v| flip(v, "pubkey", 79))),
        ("VRF root isn't", refused(&|v| flip(v, "vrf_root", 0))),
        ("chain id or role", refused(&|v| v["chain_id"] = 31338.into())),
        ("heights differ", refused(&|v| v["vrf_log_lifetime"] = 22.into())),
        ("21 to 26", refused(&|v| (v["xmss_log_lifetime"], v["vrf_log_lifetime"]) = (20.into(), 20.into()))),
    ] {
        assert!(err.contains(what), "{what}: {err}");
    }
}

/// Each of the file's epochs alone stops an import whose ceiling it reaches.
#[test]
fn far_epochs_above_the_ceiling() {
    let case = setup("far", "fresh");
    let (_board, mut client) = provisioned();
    let none = serde_json::json!([]);
    for (votes, blocks, which) in [
        (serde_json::json!([{ "source_epoch": "2000000", "target_epoch": "9" }]), none.clone(), "highest source"),
        (serde_json::json!([{ "source_epoch": "9", "target_epoch": "2000000" }]), none.clone(), "highest target"),
        (none, serde_json::json!([{ "slot": "64000000" }]), "highest block slot"),
    ] {
        let mut v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&case.protection).unwrap()).unwrap();
        (v["data"][0]["signed_attestations"], v["data"][0]["signed_blocks"]) = (votes, blocks);
        fs::write(&case.protection, v.to_string()).unwrap();
        let mut a = args(&case, true);
        a.from_stopped_signer = true;
        let err = pqimport::run(&mut client, &a, NOW, None).err().unwrap().to_string();
        assert!(err.contains(which), "{which}: {err}");
    }
}

#[test]
fn registry_missing_broken_locked() {
    let case = setup("regfile", "fresh");
    let (_board, mut client) = provisioned();
    let err = import(&mut client, &case, false, NOW, None).unwrap_err();
    assert!(err.contains("missing"), "{err}");

    fs::write(&case.registry, "not a line\n").unwrap();
    let err = import(&mut client, &case, false, NOW, None).unwrap_err();
    assert!(err.contains("line 1"), "{err}");

    fs::write(&case.registry, "arrived ab\n").unwrap();
    let err = import(&mut client, &case, false, NOW, None).unwrap_err();
    assert!(err.contains("line 1"), "{err}");

    fs::write(&case.registry, format!("arrived {} {}", "ab".repeat(40), "cd".repeat(32))).unwrap();
    let err = import(&mut client, &case, false, NOW, None).unwrap_err();
    assert!(err.contains("lacks its newline"), "{err}");

    fs::write(&case.registry, "").unwrap();
    let held = Registry::open(&case.registry, false).unwrap();
    let err = import(&mut client, &case, false, NOW, None).unwrap_err();
    assert!(err.contains("holds the registry"), "{err}");
    drop(held);

    fs::write(&case.registry, format!("arrived {} {}\n", "ab".repeat(40), "cd".repeat(32))).unwrap();
    let err = import(&mut client, &case, true, NOW, None).unwrap_err();
    assert!(err.contains("exists"), "{err}");
}

#[test]
fn refusals_before_the_tree() {
    let case = setup("refuse", "fresh");
    let (_board, mut client) = provisioned();
    let mut a = args(&case, true);
    a.trial_key = false;
    assert!(pqimport::run(&mut client, &a, NOW, None).err().unwrap().to_string().contains("--trial-key"));
    a.trial_key = true;
    a.chain_id = 1;
    assert!(pqimport::run(&mut client, &a, NOW, None).err().unwrap().to_string().contains("chain id 1"));
    a.chain_id = CHAIN;
    a.genesis_root = solo_api::MAINNET_GENESIS_VALIDATORS_ROOT;
    assert!(pqimport::run(&mut client, &a, NOW, None).err().unwrap().to_string().contains("mainnet"));
}

#[test]
fn choose_and_leaves() {
    use solo_host::leaves::choose;
    let r = choose(&[], 21, 0).unwrap();
    assert_eq!((r.lo, r.hi), (solo_api::GENERAL_START, 1 << 21));
    let r = choose(&[(17968, 17968)], 21, 0).unwrap();
    assert_eq!(r.lo, solo_api::GENERAL_START);
    let r = choose(&[(1 << 20, (1 << 20) + 10)], 21, 0).unwrap();
    assert_eq!(r.lo, (1 << 20) + 11);
    assert!(choose(&[(1 << 21, 1 << 21)], 21, 0).is_err());
    let r = choose(&[], 32, 1 << 14).unwrap();
    assert_eq!((r.lo, r.hi), (solo_api::GENERAL_START, u64::from(solo_api::GENERAL_START) + (1 << 14)));
    let r = choose(&[(1 << 20, u32::MAX - 2000)], 32, 1 << 22).unwrap();
    assert_eq!((r.lo, r.hi), (u32::MAX - 1999, 1 << 32));
    assert!(choose(&[(1 << 20, u32::MAX - 1000)], 32, 1 << 22).is_err());
}

const FULL_WINDOW: Window = Window { leaves: 1 << 14, slots: 1 << 17 };

fn full_args(case: &Case, new_registry: bool) -> Args {
    let mut a = args(case, new_registry);
    a.window = FULL_WINDOW;
    a
}

fn shake40(parts: &[&[u8]]) -> [u8; 40] {
    let mut out = [0u8; 40];
    keccak256::shake256(parts, &mut out);
    out
}

fn made_up_node20(j: u32) -> [u8; 20] {
    let mut n = [0u8; 20];
    n[..4].copy_from_slice(&j.to_le_bytes());
    n
}

fn made_up_node40(j: u32) -> [u8; 40] {
    let mut n = [0u8; 40];
    n[..4].copy_from_slice(&j.to_le_bytes());
    n
}

/// The crate's leaf hash: SHAKE256 starts, then the one-time public key.
fn xmss_leaf(p: &[u8; 20], seed: &[u8; 32], e: u32) -> [u8; 20] {
    use lean_xmss::internals::{adrs, chain_ends, wots_pk, ADRS_WOTS_PRF, V};
    let mut starts = [[0u8; 20]; V];
    keccak256::shake256(&[p, &adrs(ADRS_WOTS_PRF, e, 0, 0), seed], starts.as_flattened_mut());
    wots_pk(p, e, &chain_ends(p, e, &[0; V], &starts))
}

fn xmss_subtree_top(p: &[u8; 20], seed: &[u8; 32], sub: u64) -> [u8; 20] {
    use lean_xmss::internals::node;
    let first = (sub << 13) as u32;
    let mut level: Vec<[u8; 20]> = (0..1u32 << 13).map(|k| xmss_leaf(p, seed, first + k)).collect();
    for lev in 1..=13 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for j in 0..level.len() / 2 {
            let global = (first >> lev) + j as u32;
            next.push(node(p, lev, global, &[level[2 * j], level[2 * j + 1]]));
        }
        level = next;
    }
    level[0]
}

fn fold_xmss(p: &[u8; 20], level13: &[[u8; 20]]) -> [u8; 20] {
    use lean_xmss::internals::node;
    let mut nodes = level13.to_vec();
    for level in 14..=32 {
        let mut next = Vec::with_capacity(nodes.len() / 2);
        for j in 0..nodes.len() / 2 {
            next.push(node(p, level, j as u32, &[nodes[2 * j], nodes[2 * j + 1]]));
        }
        nodes = next;
    }
    nodes[0]
}

fn vrf_secrets(seed: &[u8; 32], start: u64, n: usize) -> Vec<[u8; 40]> {
    let mut out = Vec::with_capacity(n);
    let mut slot = start;
    while out.len() < n {
        let batch = slot >> 10;
        let mut stream = vec![0u8; 1024 * 40];
        keccak256::shake256(&[b"VRF_SECRET", seed, &batch.to_le_bytes()], &mut stream);
        let from = (slot & 1023) as usize;
        for i in from..1024 {
            if out.len() == n {
                break;
            }
            out.push(stream[i * 40..(i + 1) * 40].try_into().unwrap());
            slot += 1;
        }
    }
    out
}

fn vrf_subtree_top(seed: &[u8; 32], index: u64) -> [u8; 40] {
    let start = index << 16;
    let secrets = vrf_secrets(seed, start, 1 << 16);
    let mut level: Vec<[u8; 40]> = secrets
        .iter()
        .enumerate()
        .map(|(k, secret)| shake40(&[b"VRF_LEAF", secret, &(start + k as u64).to_le_bytes()]))
        .collect();
    while level.len() > 1 {
        level = level.as_chunks::<2>().0.iter().map(|p| shake40(&[&p[0], &p[1]])).collect();
    }
    level[0]
}

fn fold_vrf(level16: &[[u8; 40]]) -> [u8; 40] {
    let mut nodes = level16.to_vec();
    while nodes.len() > 1 {
        nodes = nodes.as_chunks::<2>().0.iter().map(|p| shake40(&[&p[0], &p[1]])).collect();
    }
    nodes[0]
}

fn write_cache(path: &Path, level: u8, nodes: &[u8]) {
    let mut out = vec![1, level];
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(nodes);
    fs::write(path, out).unwrap();
}

fn hex40(bytes: &[u8; 40]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A height-32 keystore from the fresh fixture's seeds, with made-up caches whose window nodes are the true ones.
/// `at`: the first node of level 16 in the slot window. `wrong`: nodes of the window left made-up, in the tree and in the VRF tree.
fn setup_full(tag: &str, used: &[(u32, u32)], at: u64, wrong: (Option<usize>, Option<usize>)) -> Case {
    let case = setup(tag, "fresh");
    if !used.is_empty() {
        let mut v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&case.protection).unwrap()).unwrap();
        v["data"][0]["used_leaf_ranges"] = serde_json::json!(used.iter().map(|&(first, last)| serde_json::json!({"first": first.to_string(), "last": last.to_string()})).collect::<Vec<_>>());
        fs::write(&case.protection, v.to_string()).unwrap();
    }
    let text = fs::read_to_string(&case.keystore).unwrap();
    let opened = solo_host::keystore::parse(&text).unwrap().open(PASSWORD.trim_end()).unwrap();
    let account = *opened.account_seed;
    let xmss_seed = *opened.xmss_seed;
    let vrf_seed = *opened.vrf_seed;
    let p = lean_xmss::internals::key_values(&xmss_seed, &(0..=u32::MAX)).0;
    let range = choose(used, 32, FULL_WINDOW.leaves).unwrap();
    let mut xmss = (0..1u32 << 19).map(made_up_node20).collect::<Vec<_>>();
    for sub in (u64::from(range.lo) >> 13)..=((range.hi - 1) >> 13) {
        xmss[sub as usize] = xmss_subtree_top(&p, &xmss_seed, sub);
    }
    if let Some(sub) = wrong.0 {
        xmss[sub] = made_up_node20(sub as u32);
    }
    let root = fold_xmss(&p, &xmss);
    let mut vrf = (0..1u32 << 16).map(made_up_node40).collect::<Vec<_>>();
    // Slot 0 and slot 2^32-1: the library opens the first and last slot of the cache.
    for index in [0u64, (1 << 16) - 1] {
        vrf[index as usize] = vrf_subtree_top(&vrf_seed, index);
    }
    for index in at..at + (FULL_WINDOW.slots >> 16) {
        vrf[index as usize] = vrf_subtree_top(&vrf_seed, index);
    }
    if let Some(index) = wrong.1 {
        vrf[index] = made_up_node40(index as u32);
    }
    let vrf_root = fold_vrf(&vrf);
    let mut pubkey = [0u8; 40];
    pubkey[..20].copy_from_slice(&p);
    pubkey[20..].copy_from_slice(&root);
    fs::write(
        &case.keystore,
        cheap(&text, account, PASSWORD.trim_end(), |v| {
            v["xmss_log_lifetime"] = 32.into();
            v["vrf_log_lifetime"] = 32.into();
            v["pubkey"] = hex40(&pubkey).into();
            v["vrf_root"] = hex40(&vrf_root).into();
        }),
    )
    .unwrap();
    let mut list: serde_json::Value = serde_json::from_str(&fs::read_to_string(&case.protection).unwrap()).unwrap();
    list["data"][0]["pubkey"] = format!("0x{}", hex40(&pubkey)).into();
    fs::write(&case.protection, list.to_string()).unwrap();
    write_cache(&case.keystore.with_extension("xmsscache"), 13, xmss.as_flattened());
    write_cache(&case.keystore.with_extension("vrfcache"), 16, vrf.as_flattened());
    case
}

fn nothing_written(client: &mut Client<BoardPort>, case: &Case) {
    assert!(!case.registry.exists() || fs::read_to_string(&case.registry).unwrap().is_empty(), "no registry line");
    assert!(!case.dir.exists(), "no directory");
    assert!(admin::key_status(client, 0).is_err(), "nothing on the board");
}

#[test]
fn a_full_key_imports_and_signs() {
    let case = setup_full("full", &[], 5, (None, None));
    let (_board, mut client) = provisioned();
    // 5 * 2^16 slots on: epoch 10242 now, and the slot window begins at node 5 of level 16.
    let now = NOW + 12 * 5 * (1 << 16);
    let lines = pqimport::run(&mut client, &full_args(&case, true), now, None).expect("import");
    assert!(lines.iter().any(|l| l.contains("ends with leaf 1064959 and, for blocks, with slot 458751")), "{lines:?}");
    let tree = Tree::open(&case.dir).unwrap();
    assert_eq!(tree.b(), 32);
    let range = tree.keystore_range().unwrap();
    assert_eq!(range.lo, solo_api::GENERAL_START);
    assert_eq!(range.hi, u64::from(solo_api::GENERAL_START) + FULL_WINDOW.leaves);
    let status = admin::key_status(&mut client, 0).unwrap();
    assert_eq!(status.next_leaf, solo_api::GENERAL_START);
    let (source, target) = (10244, 10245);
    let body = duty::attestation_body(target * 32, source, target, &duty::attestation_root(source, target));
    let vote = sign::sign(&mut client, &tree, 0, 0, &body).expect("attest");
    assert_eq!(vote.e, 1 << 20);
    let slot = target as u32 * 32;
    let root = duty::slot_root(1, slot.into());
    let (old_mix, nodes) = duty::made_up_mix_and_nodes(&root);
    let block = duty::block_body(slot.into(), &root, &old_mix, &nodes, &tree.upper(slot).unwrap());
    let (signed, written) = duty::sign_block(&mut client, &tree, 0, &block).expect("block");
    written.expect("last-block.bin");
    assert_eq!(signed.e, (1 << 20) + 1);
    let (envelope, _) = duty::sign_envelope(&mut client, &tree, 0, None, None).expect("envelope");
    assert_eq!(envelope.e, (1 << 20) + 2);
    let listed: serde_json::Value = serde_json::from_str(&fs::read_to_string(&case.protection).unwrap()).unwrap();
    let ranges = listed["data"][0]["used_leaf_ranges"].as_array().unwrap();
    assert_eq!(ranges.len(), 1, "{listed}");
    assert_eq!(ranges[0]["first"], range.lo.to_string());
    assert_eq!(ranges[0]["last"], u32::MAX.to_string(), "to the key's end, not the window's");
}

/// The rest of a full key outside the window isn't free for a second board: neither after an import nor beside one.
#[test]
fn a_second_import_of_a_full_key_is_refused() {
    let case = setup_full("full-second", &[], 0, (None, None));
    let (_first, mut first) = provisioned();
    let (_second, mut second) = provisioned_as("another serial");
    let other = |word: bool| {
        let mut a = full_args(&case, true);
        (a.registry, a.dir, a.from_stopped_signer) = (case.registry.with_extension("second"), case.dir.with_extension("second"), word);
        a
    };
    // Both began before either wrote its leaves; the first one to write them has them.
    assert_eq!(pqimport::run(&mut second, &other(false), NOW, Some(Cut::AfterRegistry)).unwrap_err().to_string(), "cut");
    assert_eq!(pqimport::run(&mut first, &full_args(&case, true), NOW, Some(Cut::AfterProtection)).unwrap_err().to_string(), "cut");
    for word in [false, true] {
        let mut a = other(word);
        a.new_registry = false;
        let err = pqimport::run(&mut second, &a, NOW, None).unwrap_err().to_string();
        assert!(err.contains("another import has taken them"), "{err}");
        // And one that begins only now.
        let mut a = other(word);
        (a.registry, a.dir) = (case.registry.with_extension("third"), case.dir.with_extension("third"));
        let err = pqimport::run(&mut second, &a, NOW, None).unwrap_err().to_string();
        assert!(err.contains("fewer than 1024 leaves"), "{err}");
        let _ = fs::remove_file(&a.registry);
    }
    pqimport::run(&mut first, &full_args(&case, false), NOW, None).expect("the first goes on");
}

/// A leaf another signer used above the window, after the import began: the rest of the key isn't ours any more.
#[test]
fn a_leaf_used_above_the_window_since_the_first_run_is_refused() {
    let case = setup_full("full-above", &[], 0, (None, None));
    let (_board, mut client) = provisioned();
    assert_eq!(pqimport::run(&mut client, &full_args(&case, true), NOW, Some(Cut::AfterRegistry)).unwrap_err().to_string(), "cut");
    let mut v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&case.protection).unwrap()).unwrap();
    v["data"][0]["used_leaf_ranges"] = serde_json::json!([{ "first": "9000000", "last": "9000000" }]);
    fs::write(&case.protection, v.to_string()).unwrap();
    let mut a = full_args(&case, false);
    a.from_stopped_signer = true;
    let err = pqimport::run(&mut client, &a, NOW, None).unwrap_err().to_string();
    assert!(err.contains("another signer or another import"), "{err}");
}

/// Caches that lead to the keystore's roots, but not from its seeds: the trees built from the seeds don't meet them.
#[test]
fn caches_of_another_seed_are_refused() {
    for (tag, wrong, what) in [
        ("full-seed", (Some((1usize << 7) + 1), None), "subtree 129 doesn't lead to the cached node"),
        ("full-vrf-seed", (None, Some(1usize)), "slot 65536 doesn't lead to the root"),
    ] {
        let case = setup_full(tag, &[], 0, wrong);
        let (_board, mut client) = provisioned();
        let err = pqimport::run(&mut client, &full_args(&case, true), NOW, None).unwrap_err().to_string();
        // Several batches of the same subtree fail; any of them may be the one named.
        let named = err.contains(what) || (wrong.1.is_some() && err.contains("doesn't lead to the root"));
        assert!(named, "{what}: {err}");
        assert!(admin::key_status(&mut client, 0).is_err() && !case.dir.join("key.txt").exists());
    }
}

#[test]
fn the_slot_window_begins_with_the_epoch_and_ends_with_the_tree() {
    let mut schedule = Schedule { entries: [None; solo_api::MAX_FORKS] };
    schedule.entries[0] = Some(ForkEntry { epoch: 0, version: [1, 0, 0, 0], slot_ms: 12_000, slots_per_epoch: 8, pq: true });
    schedule.entries[1] = Some(ForkEntry { epoch: 10, version: [2, 0, 0, 0], slot_ms: 12_000, slots_per_epoch: 16, pq: false });
    for epoch in 1..30 {
        let slot = pqimport::first_slot_of(epoch, &schedule).unwrap();
        assert_eq!((solo_duty::epoch_of(&schedule, slot).ok(), solo_duty::epoch_of(&schedule, slot - 1).ok()), (Some(epoch), Some(epoch - 1)));
    }
    let window = |slot: u64| pqimport::slot_window(5 + slot / 16, &schedule, FULL_WINDOW);
    assert_eq!(window(0).unwrap(), 0..=131071);
    assert_eq!(window(1 << 16).unwrap(), 1 << 16..=(3 << 16) - 1);
    assert_eq!(window((1 << 32) - 16).unwrap(), (65535 << 16)..=u32::MAX);
    assert!(window(1 << 32).is_err());
}

#[test]
fn a_flipped_cache_or_a_bad_header_is_refused_and_nothing_is_written() {
    let case = setup_full("full-bad", &[], 0, (None, None));
    let (_board, mut client) = provisioned();
    let xmss = case.keystore.with_extension("xmsscache");
    let vrf = case.keystore.with_extension("vrfcache");
    let refuse = |client: &mut Client<BoardPort>, case: &Case, needle: &str| {
        let err = pqimport::run(client, &full_args(case, true), NOW, None).unwrap_err().to_string();
        assert!(err.contains(needle), "{needle}: {err}");
        nothing_written(client, case);
        let _ = fs::remove_file(&case.registry);
    };
    let flip = |path: &Path, at: usize| {
        let mut bytes = fs::read(path).unwrap();
        bytes[at] ^= 1;
        fs::write(path, bytes).unwrap();
    };
    // Node 0 of each cache is outside the leaf window; node 2 of the VRF cache is outside the slot window.
    let good_xmss = fs::read(&xmss).unwrap();
    let good_vrf = fs::read(&vrf).unwrap();
    flip(&xmss, 10);
    refuse(&mut client, &case, "the tree cache isn't this key's");
    fs::write(&xmss, &good_xmss).unwrap();
    flip(&vrf, 10 + 2 * 40);
    refuse(&mut client, &case, "the VRF cache isn't this key's");
    fs::write(&vrf, &good_vrf).unwrap();
    for (path, good) in [(&xmss, &good_xmss), (&vrf, &good_vrf)] {
        for (at, what) in [(0, "version 0"), (1, ": level"), (2, "first index 1"), (6, "last index 4294967294")] {
            flip(path, at);
            refuse(&mut client, &case, what);
            fs::write(path, good).unwrap();
        }
    }
    fs::write(&xmss, &good_xmss[..good_xmss.len() - 1]).unwrap();
    refuse(&mut client, &case, "bytes");
    fs::write(&xmss, &good_xmss).unwrap();
    fs::remove_file(&xmss).unwrap();
    refuse(&mut client, &case, "xmsscache");
}

#[test]
fn used_leaves_that_end_unaligned_give_an_unaligned_lo_and_its_path() {
    let last = solo_api::GENERAL_START + 100;
    let case = setup_full("full-unaligned", &[(solo_api::GENERAL_START, last)], 0, (None, None));
    let (_board, mut client) = provisioned();
    let mut a = full_args(&case, true);
    a.from_stopped_signer = true;
    pqimport::run(&mut client, &a, NOW, None).expect("import");
    let tree = Tree::open(&case.dir).unwrap();
    let range = tree.keystore_range().unwrap();
    assert_eq!(range.lo, last + 1);
    assert_ne!(range.lo % (1 << 13), 0);
    tree.path(range.lo).expect("the unaligned lo climbs");
}

#[test]
fn a_full_key_cut_after_the_registry_or_the_trees_goes_on() {
    let case = setup_full("full-cuts", &[], 0, (None, None));
    let (_board, mut client) = provisioned();
    assert_eq!(pqimport::run(&mut client, &full_args(&case, true), NOW, Some(Cut::AfterRegistry)).unwrap_err().to_string(), "cut");
    assert_eq!(pqimport::run(&mut client, &full_args(&case, false), NOW, Some(Cut::AfterTrees)).unwrap_err().to_string(), "cut");
    assert_eq!(pqimport::run(&mut client, &full_args(&case, false), NOW, Some(Cut::AfterKeyTxt)).unwrap_err().to_string(), "cut");
    // 2^16 slots later the window would begin one step on; the directory keeps the one it was made with.
    let lines = pqimport::run(&mut client, &full_args(&case, false), NOW + 12 * (1 << 16), None).expect("goes on");
    assert!(lines.iter().any(|l| l.contains("with slot 131071")), "{lines:?}");
    assert_eq!(admin::key_status(&mut client, 0).unwrap().ceiling, CEILING);
}

#[test]
fn heights_27_and_31_are_refused() {
    let case = setup("full-height", "fresh");
    let text = fs::read_to_string(&case.keystore).unwrap();
    let account = *solo_host::keystore::parse(&text).unwrap().open(PASSWORD.trim_end()).unwrap().account_seed;
    let (_board, mut client) = provisioned();
    for b in [27u8, 31] {
        fs::write(
            &case.keystore,
            cheap(&text, account, PASSWORD.trim_end(), |v| {
                v["xmss_log_lifetime"] = b.into();
                v["vrf_log_lifetime"] = b.into();
            }),
        )
        .unwrap();
        let err = import(&mut client, &case, true, NOW, None).unwrap_err();
        assert!(err.contains(&format!("the key height is {b}: pq-import takes 21 to 26, or a full key of 32")), "{err}");
    }
}

#[test]
fn a_full_keys_directory_ends_with_its_window() {
    let case = setup_full("full-end", &[], 0, (None, None));
    let (_board, mut client) = provisioned();
    pqimport::run(&mut client, &full_args(&case, true), NOW, None).expect("import");
    let tree = Tree::open(&case.dir).unwrap();
    let range = tree.keystore_range().unwrap();
    tree.path((range.hi - 1) as u32).expect("the last leaf of the window");
    let err = tree.path(range.hi as u32).err().unwrap().to_string();
    assert!(err.contains("outside the leaves this directory has: 1048576..1064960"), "{err}");
}
