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
use solo_host::link::{Client, Port};
use solo_host::pqimport::{self, Args, Cut};
use solo_host::registry::Registry;
use solo_host::sign;
use solo_host::testkey::Tree;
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
    let r = choose(&[], 21).unwrap();
    assert_eq!((r.lo, r.hi), (solo_api::GENERAL_START, 1 << 21));
    let r = choose(&[(17968, 17968)], 21).unwrap();
    assert_eq!(r.lo, solo_api::GENERAL_START);
    let r = choose(&[(1 << 20, (1 << 20) + 10)], 21).unwrap();
    assert_eq!(r.lo, (1 << 20) + 11);
    assert!(choose(&[(1 << 21, 1 << 21)], 21).is_err());
}
