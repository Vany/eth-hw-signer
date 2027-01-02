//! `pq-import`: a key made by pqkeygen into the test board. First everything that can be refused
//! without writing, then the registry, the trees, the protection file, `key.txt`, and last the board's three orders. A cut
//! after any of them leaves a key that signs nothing, and the same command goes on from there.
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use lean_vrf::VrfKey;
use solo_api::records::{LeafRange, Network, Phase, Schedule};
use solo_api::wire::{self, Fee, KeyStatus};
use solo_api::{KeyId, Node, MAINNET_GENESIS_VALIDATORS_ROOT, N};
use solo_duty::epoch_of;

use crate::admin::{self, Keys};
use crate::keystore::{self, Opened, Parsed};
use crate::leaves;
use crate::link::{Client, Port};
use crate::protection::{self, History, Loaded, Taken};
use crate::registry::{self, KeyLine, Registry};
use crate::testkey::{self, Tree, Window, B_FULL};
use crate::hex;

#[derive(Debug)]
pub enum Error {
    Link(crate::link::Error),
    Tree(testkey::Error),
    Admin(admin::Error),
    Keystore(keystore::Error),
    Protection(protection::Error),
    Leaves(leaves::Error),
    Registry(registry::Error),
    Bad(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Link(e) => write!(f, "{e}"),
            Error::Tree(e) => write!(f, "{e}"),
            Error::Admin(e) => write!(f, "{e}"),
            Error::Keystore(e) => write!(f, "{e}"),
            Error::Protection(e) => write!(f, "{e}"),
            Error::Leaves(e) => write!(f, "{e}"),
            Error::Registry(e) => write!(f, "{e}"),
            Error::Bad(m) => write!(f, "{m}"),
        }
    }
}

impl From<crate::link::Error> for Error {
    fn from(e: crate::link::Error) -> Self {
        Error::Link(e)
    }
}
impl From<testkey::Error> for Error {
    fn from(e: testkey::Error) -> Self {
        Error::Tree(e)
    }
}
impl From<admin::Error> for Error {
    fn from(e: admin::Error) -> Self {
        Error::Admin(e)
    }
}
impl From<keystore::Error> for Error {
    fn from(e: keystore::Error) -> Self {
        Error::Keystore(e)
    }
}
impl From<protection::Error> for Error {
    fn from(e: protection::Error) -> Self {
        Error::Protection(e)
    }
}
impl From<leaves::Error> for Error {
    fn from(e: leaves::Error) -> Self {
        Error::Leaves(e)
    }
}
impl From<registry::Error> for Error {
    fn from(e: registry::Error) -> Self {
        Error::Registry(e)
    }
}

fn bad(m: impl Into<String>) -> Error {
    Error::Bad(m.into())
}

/// What the command line gives.
pub struct Args {
    pub key: KeyId,
    pub keystore: PathBuf,
    pub protection: PathBuf,
    pub password_file: PathBuf,
    pub chain_id: u64,
    pub genesis_root: [u8; 32],
    pub genesis_time: u64,
    pub registry: PathBuf,
    pub new_registry: bool,
    pub dir: PathBuf,
    pub ceiling: u64,
    pub fee: Option<[u8; 20]>,
    pub trial_key: bool,
    pub from_stopped_signer: bool,
    /// Leaves and VRF slots a full key's directory holds. Short keys ignore it.
    pub window: Window,
}

/// Where a test stops the command, after a write or a board act that has already landed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    AfterTrees,
    AfterRegistry,
    AfterProtection,
    AfterKeyTxt,
    AfterImport,
    AfterArrived,
    AfterRecover,
    AfterRaise,
    AfterExtend,
}

fn cut(at: Option<Cut>, here: Cut) -> Result<(), Error> {
    if at == Some(here) {
        Err(bad("cut"))
    } else {
        Ok(())
    }
}

/// The epoch of `now`, unix seconds, under `schedule`. 0 before genesis.
pub fn epoch_now(now: u64, genesis_time: u64, schedule: &Schedule) -> Result<u64, Error> {
    if now < genesis_time {
        return Ok(0);
    }
    let mut elapsed_ms = u128::from(now - genesis_time).checked_mul(1000).ok_or_else(|| bad("the time since genesis doesn't fit"))?;
    let mut entries = schedule.entries.iter().flatten();
    let mut current = entries.next().ok_or_else(|| bad("the board's schedule has no entry"))?;
    for next in entries {
        let span_epochs = next.epoch.checked_sub(current.epoch).ok_or_else(|| bad("the board's schedule"))?;
        let epoch_ms = u128::from(current.slot_ms)
            .checked_mul(u128::from(current.slots_per_epoch))
            .ok_or_else(|| bad("an epoch length doesn't fit"))?;
        let span_ms = u128::from(span_epochs).checked_mul(epoch_ms).ok_or_else(|| bad("a fork's length doesn't fit"))?;
        if elapsed_ms < span_ms {
            let into = u64::try_from(elapsed_ms / epoch_ms).map_err(|_| bad("the epoch doesn't fit"))?;
            return current.epoch.checked_add(into).ok_or_else(|| bad("the epoch doesn't fit"));
        }
        elapsed_ms -= span_ms;
        current = next;
    }
    let epoch_ms = u128::from(current.slot_ms)
        .checked_mul(u128::from(current.slots_per_epoch))
        .ok_or_else(|| bad("an epoch length doesn't fit"))?;
    if epoch_ms == 0 {
        return Err(bad("an epoch length is 0"));
    }
    let into = u64::try_from(elapsed_ms / epoch_ms).map_err(|_| bad("the epoch doesn't fit"))?;
    current.epoch.checked_add(into).ok_or_else(|| bad("the epoch doesn't fit"))
}

fn abs_dir(dir: &Path) -> Result<PathBuf, Error> {
    if dir.exists() {
        fs::canonicalize(dir).map_err(|e| bad(format!("{}: {e}", dir.display())))
    } else {
        std::path::absolute(dir).map_err(|e| bad(format!("{}: {e}", dir.display())))
    }
}

fn dir_nonempty(dir: &Path) -> Result<bool, Error> {
    if !dir.exists() {
        return Ok(false);
    }
    Ok(fs::read_dir(dir).map_err(|e| bad(format!("{}: {e}", dir.display())))?.next().is_some())
}

fn touches(first: u32, last: u32, lo: u32, hi: u64) -> bool {
    u64::from(first) < hi && u64::from(last) >= u64::from(lo)
}

fn info_text<P: Port>(client: &mut Client<P>) -> Result<String, Error> {
    let bytes = client.call(wire::INFO, &[])?;
    String::from_utf8(bytes).map_err(|_| bad("INFO isn't text"))
}

fn key_status_opt<P: Port>(client: &mut Client<P>, key: KeyId) -> Result<Option<KeyStatus>, Error> {
    match client.call(wire::KEY_STATUS, &[key]) {
        Ok(bytes) => KeyStatus::read(&bytes).map(Some).ok_or_else(|| bad("KEY_STATUS reply doesn't parse")),
        Err(crate::link::Error::Refused(solo_api::Refusal::UnknownKey)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn check_heights(parsed: &Parsed) -> Result<u8, Error> {
    let xmss = parsed.xmss_log_lifetime;
    let vrf = parsed.vrf_log_lifetime.ok_or_else(|| bad("a validator key has a VRF height"))?;
    if xmss != vrf {
        return Err(bad("the XMSS and VRF heights differ"));
    }
    if !(21..=26).contains(&xmss) && xmss != B_FULL {
        return Err(bad(format!("the key height is {xmss}: pq-import takes 21 to 26, or a full key of 32")));
    }
    Ok(xmss)
}

/// The first slot of `epoch` under `schedule`. 0 for epoch 0.
pub fn first_slot_of(epoch: u64, schedule: &Schedule) -> Result<u64, Error> {
    let mut entries = schedule.entries.iter().flatten();
    let mut current = entries.next().ok_or_else(|| bad("the board's schedule has no entry"))?;
    let mut slot = 0u64;
    for next in entries {
        if epoch < next.epoch {
            break;
        }
        let span = next.epoch.checked_sub(current.epoch).ok_or_else(|| bad("the board's schedule"))?;
        slot = slot
            .checked_add(span.checked_mul(u64::from(current.slots_per_epoch)).ok_or_else(|| bad("a fork's length doesn't fit"))?)
            .ok_or_else(|| bad("the first slot doesn't fit"))?;
        current = next;
    }
    let into = epoch.checked_sub(current.epoch).ok_or_else(|| bad("the epoch is before the schedule"))?;
    slot.checked_add(into.checked_mul(u64::from(current.slots_per_epoch)).ok_or_else(|| bad("an epoch's slots don't fit"))?)
        .ok_or_else(|| bad("the first slot doesn't fit"))
}

/// Size first, then the 10-byte header: version 1, `level`, first index 0, last index `2^32-1`.
fn read_cache(path: &Path, level: u8, nodes: usize, node_len: usize) -> Result<Vec<u8>, Error> {
    let name = path.display();
    let meta = fs::metadata(path).map_err(|e| bad(format!("{name}: {e}")))?;
    let want = 10 + nodes * node_len;
    if meta.len() != want as u64 {
        return Err(bad(format!("{name}: {} bytes, not {want}", meta.len())));
    }
    let bytes = fs::read(path).map_err(|e| bad(format!("{name}: {e}")))?;
    if bytes[0] != 1 {
        return Err(bad(format!("{name}: version {}, not 1", bytes[0])));
    }
    if bytes[1] != level {
        return Err(bad(format!("{name}: level {}, not {level}", bytes[1])));
    }
    let first = u32::from_le_bytes(bytes[2..6].try_into().expect("4"));
    let last = u32::from_le_bytes(bytes[6..10].try_into().expect("4"));
    if first != 0 {
        return Err(bad(format!("{name}: first index {first}, not 0")));
    }
    if last != u32::MAX {
        return Err(bad(format!("{name}: last index {last}, not {}", u32::MAX)));
    }
    Ok(bytes)
}

/// The two cache files of a full key, every node of them checked against the public key and the VRF root. Gives the tree's
/// levels from 13 up, and the VRF key.
fn full_caches(keystore: &Path, pubkey: &[u8; 40], vrf_seed: &[u8; 32], vrf_root: &[u8; 40]) -> Result<(Vec<Node>, VrfKey), Error> {
    let p: &[u8; N] = pubkey[..N].try_into().expect("20");
    let bytes = read_cache(&keystore.with_extension("xmsscache"), 13, 1 << 19, N)?;
    let upper = testkey::full_upper(p, bytes[10..].as_chunks().0)?;
    if upper.last().map(|root| &root[..]) != Some(&pubkey[N..]) {
        return Err(bad("the tree cache isn't this key's: it doesn't lead to the public key's root"));
    }
    // The library's own cache has the same bytes behind version and level; it folds them to the root too.
    let bytes = read_cache(&keystore.with_extension("vrfcache"), 16, 1 << 16, 40)?;
    let vrf = VrfKey::from_cache_bytes(*vrf_seed, vrf_root, &bytes[2..])
        .ok_or_else(|| bad("the VRF cache isn't this key's: it doesn't lead to the keystore's VRF root"))?;
    Ok((upper, vrf))
}

/// The slots a full key's `vrf.bin` covers: from the first epoch the key may sign for on.
pub fn slot_window(c_max: u64, schedule: &Schedule, window: Window) -> Result<std::ops::RangeInclusive<u32>, Error> {
    let first_of_epoch = first_slot_of(c_max, schedule)?;
    if first_of_epoch >= 1u64 << 32 {
        return Err(bad(format!("the first slot of epoch {c_max} is {first_of_epoch}, at or above 2^32")));
    }
    let first = first_of_epoch & !(testkey::VRF_ALIGN - 1);
    let last = first.saturating_add(window.slots).saturating_sub(1).min(u64::from(u32::MAX));
    let first = u32::try_from(first).map_err(|_| bad("the first slot doesn't fit 32 bits"))?;
    let last = u32::try_from(last).map_err(|_| bad("the last slot doesn't fit 32 bits"))?;
    Ok(first..=last)
}

fn c_max_of(epoch_now: u64, history: &History, schedule: &Schedule) -> Result<(u64, &'static str), Error> {
    let mut best = epoch_now.checked_add(1).ok_or_else(|| bad("the epoch now plus one doesn't fit"))?;
    let mut which = "the epoch now plus one";
    if let Some(source) = history.highest_source {
        if source > best {
            best = source;
            which = "the highest source";
        }
    }
    if let Some(target) = history.highest_target {
        if target > best {
            best = target;
            which = "the highest target";
        }
    }
    if let Some(slot) = history.highest_block_slot {
        let epoch = epoch_of(schedule, slot).map_err(|_| bad("the highest block slot has no epoch"))?;
        if epoch > best {
            best = epoch;
            which = "the epoch of the highest block slot";
        }
    }
    Ok((best, which))
}

fn pubkey_of(bytes: &[u8; 40]) -> solo_api::PublicKey {
    solo_api::PublicKey { p: bytes[..20].try_into().expect("20"), root: bytes[20..].try_into().expect("20") }
}

fn compare_status(status: &KeyStatus, pubkey: &solo_api::PublicKey, range: LeafRange, ceiling: u64, c_max: u64, fee: Option<[u8; 20]>) -> Result<(), Error> {
    if status.pubkey != *pubkey {
        return Err(bad("the board's public key isn't the keystore's"));
    }
    if status.range != range {
        return Err(bad("the board's leaf range isn't the one asked"));
    }
    if status.ceiling != ceiling {
        return Err(bad(format!("the board's ceiling is {}, not {ceiling}", status.ceiling)));
    }
    if u64::from(status.next_leaf) < u64::from(range.lo) || u64::from(status.next_leaf) > range.hi {
        return Err(bad(format!("next_leaf {} is outside the range {}..{}", status.next_leaf, range.lo, range.hi)));
    }
    if fee.is_some() && status.fee.map(|fee| fee.address) != fee {
        return Err(bad("the key has its ceiling, but the board shows another fee recipient than the one given"));
    }
    let source = c_max.checked_add(1).ok_or_else(|| bad("c_max + 1 doesn't fit"))?;
    let target = c_max.checked_add(2).ok_or_else(|| bad("c_max + 2 doesn't fit"))?;
    if status.marks.att_source_min < source {
        return Err(bad(format!("the source mark is {}, below {source}", status.marks.att_source_min)));
    }
    if status.marks.att_target_next < target {
        return Err(bad(format!("the target mark is {}, below {target}", status.marks.att_target_next)));
    }
    Ok(())
}

fn print_done(key: KeyId, status: &KeyStatus, range: LeafRange) -> Vec<String> {
    let fee = match status.fee {
        Some(fee) => format!("fee recipient {}", admin::address_text(&fee.address)),
        None => "fee recipient none".to_string(),
    };
    let mut lines = vec![
        format!("key slot {key}"),
        format!("pubkey {}", hex(&testkey::pubkey_bytes(&status.pubkey))),
        format!("leaves {}..{}", range.lo, range.hi),
    ];
    lines.extend(admin::marks_lines(&status.marks));
    lines.push(format!("ceiling {}", status.ceiling));
    lines.push(fee);
    lines.push("the old signer and every other copy of the keystore must never sign again".into());
    lines.push("nobody signs the protection file: if it was old or edited, leaves can be used twice. Keep no older copy of it".into());
    lines.push("send the registration now, not earlier".into());
    lines
}

fn random16() -> Result<[u8; 16], Error> {
    let mut out = [0u8; 16];
    fs::File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut out)).map_err(|e| bad(format!("/dev/urandom: {e}")))?;
    Ok(out)
}

fn network_of(args: &Args) -> Network {
    Network { genesis_validators_root: args.genesis_root, chain_id: args.chain_id, genesis_time: args.genesis_time }
}

/// The whole command. `now` is unix seconds. `cut_at` is for the tests: production passes `None`.
pub fn run<P: Port>(client: &mut Client<P>, args: &Args, now: u64, cut_at: Option<Cut>) -> Result<Vec<String>, Error> {
    if args.chain_id == 1 {
        return Err(bad("chain id 1 is mainnet: pq-import takes a development network"));
    }
    if args.genesis_root == MAINNET_GENESIS_VALIDATORS_ROOT {
        return Err(bad("mainnet's genesis root: pq-import takes a development network"));
    }
    if !args.trial_key {
        return Err(bad("--trial-key is needed: the test board protects no key"));
    }

    // 1. Keystore, strictly.
    let chain_u32 = u32::try_from(args.chain_id).map_err(|_| bad("chain id doesn't fit 32 bits"))?;
    let keystore_text = fs::read_to_string(&args.keystore).map_err(|e| bad(format!("{}: {e}", args.keystore.display())))?;
    let parsed = keystore::parse(&keystore_text)?;
    let password = keystore::password_from_file(&fs::read(&args.password_file).map_err(|e| bad(format!("{}: {e}", args.password_file.display())))?)?;
    let opened: Opened = parsed.open(&password)?;
    if parsed.role != 0 {
        return Err(bad("the keystore's role isn't 0: pq-import takes a validator"));
    }
    parsed.check_caller(chain_u32, 0)?;
    let b = check_heights(&parsed)?;
    let pubkey_bytes = parsed.pubkey;
    let vrf_root = parsed.vrf_root.ok_or_else(|| bad("a validator keystore needs vrf_root"))?;

    // 2. Protection file, strictly, and ours until the end.
    let _lock = protection::lock(&args.protection)?;
    let protection = Loaded::read(&args.protection)?;
    protection.check_root(&args.genesis_root)?;

    let p = keystore::public_param(&opened.xmss_seed, b)?;
    if p != pubkey_bytes[..20] {
        return Err(bad("the public parameter does not match the seed"));
    }
    let full = match b {
        B_FULL => Some(full_caches(&args.keystore, &pubkey_bytes, &opened.vrf_seed, &vrf_root)?),
        _ => None,
    };

    // 4. The board.
    let info = info_text(client)?;
    if admin::info_value(&info, "board_state") != Some("ready") {
        return Err(bad("the board isn't ready"));
    }
    let board_id = admin::board_id(&info)?;
    let keys: Keys = admin::keys(client)?;
    let pk = pubkey_of(&pubkey_bytes);
    let hash = admin::pubkey_hash(&pk);
    let entry = keys.entries.iter().find(|e| e.pubkey_hash == hash);
    let known = entry.is_some();
    if let Some(entry) = entry {
        match entry.slot {
            None => return Err(bad("the board held this key once and never takes it again")),
            Some(slot) if slot != args.key => return Err(bad(format!("the board holds this key in slot {slot}, not --key {}", args.key))),
            Some(_) => {}
        }
    } else if let Some(status) = key_status_opt(client, args.key)? {
        if testkey::pubkey_bytes(&status.pubkey) != pubkey_bytes {
            return Err(bad(format!("slot {} holds another key", args.key)));
        }
    }

    // 7, the reading half: what an earlier run wrote decides the leaves.
    let mut dir = abs_dir(&args.dir)?;
    let mut registry = Registry::open(&args.registry, args.new_registry)?;
    let held = registry.key_of(&pubkey_bytes).cloned();
    match &held {
        Some(line) if line.board_id != board_id => return Err(bad("the registry names another board for this key: one key goes to one board")),
        Some(line) if line.dir != dir => return Err(bad(format!("the registry names another directory for this key: {}", line.dir.display()))),
        Some(_) => {}
        None if known => return Err(bad("the board holds this key, but the registry doesn't know it: this isn't the registry it was imported with")),
        None if dir_nonempty(&dir)? => return Err(bad(format!("{} exists and isn't empty", dir.display()))),
        None => {}
    }

    // 5. Leaves. What the file lists, without the range an earlier run of this import took.
    let import = match &held {
        Some(line) => line.import,
        None => random16()?,
    };
    // To the key's end, also where the board gets only a full key's window: a file that leaves the rest free would let a
    // second board take it and vote beside the first.
    let taken = |range: LeafRange| Taken { first: range.lo, last: u32::MAX >> (32 - b), import };
    let (range, history) = match &held {
        Some(line) => {
            let range = LeafRange { lo: line.lo, hi: line.hi };
            if !range.fits(b) {
                return Err(bad("the registry's leaves don't fit the key"));
            }
            let history = protection.history(&pubkey_bytes, Some(&taken(range)))?;
            if let Some((first, last)) = history.used.iter().find(|&&(first, last)| touches(first, last, range.lo, 1 << b)) {
                return Err(bad(format!("the protection file lists leaves {first}..={last}, which this import chose or keeps from others: another signer or another import has taken them since, or a program dropped our mark solo_import from the file")));
            }
            (range, history)
        }
        None => {
            let history = protection.history(&pubkey_bytes, None)?;
            (leaves::choose(&history.used, b, args.window.leaves)?, history)
        }
    };

    // 3. Duties.
    if history.did_duties() && !args.from_stopped_signer {
        return Err(bad("this key has done duties: --from-stopped-signer says the old signer is stopped for good and this is its last export"));
    }

    // 4, the marks.
    let epoch = epoch_now(now, args.genesis_time, &keys.schedule)?;
    let (c_max, which) = c_max_of(epoch, &history, &keys.schedule)?;
    let need = c_max.checked_add(2).ok_or_else(|| bad("c_max + 2 doesn't fit"))?;
    if need > args.ceiling {
        return Err(bad(format!("the first vote could have target {need}, above --ceiling {}: the highest epoch is {c_max}, {which}", args.ceiling)));
    }

    let mut vrf_slots = match b {
        B_FULL => slot_window(c_max, &keys.schedule, args.window)?,
        _ => 0..=(1u32 << b) - 1,
    };

    // Registry before the trees, so a cut after the trees can go on: without the line a nonempty directory is refused.
    if held.is_none() {
        fs::create_dir_all(&dir).map_err(|e| bad(format!("{}: {e}", dir.display())))?;
        dir = abs_dir(&dir)?;
        registry.write_key(KeyLine { pubkey: pubkey_bytes, lo: range.lo, hi: range.hi, board_id, import, dir: dir.clone() })?;
    }
    cut(cut_at, Cut::AfterRegistry)?;

    // 6. Trees.
    let network = network_of(args);
    if !dir.join("key.txt").exists() {
        if let Some((upper, vrf)) = &full {
            testkey::write_full(&dir, &opened.xmss_seed, &p, range, vrf_slots.clone(), upper, vrf)?;
        } else {
            let (built_pk, built_vrf) = testkey::write_from_seeds(&dir, &opened.xmss_seed, &opened.vrf_seed, b, vrf_slots.clone())?;
            if built_pk != pubkey_bytes {
                return Err(bad("the tree's public key isn't the keystore's"));
            }
            if built_vrf != vrf_root {
                return Err(bad("the tree's VRF root isn't the keystore's"));
            }
        }
        cut(cut_at, Cut::AfterTrees)?;
    } else {
        let tree = Tree::open(&dir)?;
        if testkey::pubkey_bytes(tree.pubkey()) != pubkey_bytes {
            return Err(bad("the directory's public key isn't the keystore's"));
        }
        if tree.vrf_root() != &vrf_root {
            return Err(bad("the directory's VRF root isn't the keystore's"));
        }
        if tree.keystore_range() != Some(range) {
            return Err(bad("the directory's leaf range isn't the one chosen"));
        }
        match tree.keystore_network() {
            Some(n) if n == network => {}
            _ => return Err(bad("the directory's network isn't the one given")),
        }
        vrf_slots = tree.vrf_slots().clone();
    }

    // 8. Protection file, then key.txt.
    protection::mark_used(&protection, &pubkey_bytes, &taken(range))?;
    cut(cut_at, Cut::AfterProtection)?;
    if !dir.join("key.txt").exists() {
        testkey::write_keystore_key(&dir, b, &pubkey_bytes, &vrf_root, range, &network, vrf_slots.clone())?;
    }
    cut(cut_at, Cut::AfterKeyTxt)?;

    board_steps(client, args, &opened, &mut registry, &dir, board_id, pubkey_bytes, range, c_max, cut_at).map(|mut lines| {
        lines.insert(0, format!("every vote and block up to epoch {c_max} counts as signed elsewhere: {which}"));
        if b == B_FULL {
            lines.push(format!("this directory ends with leaf {} and, for blocks, with slot {}: no command makes the next part of the trees", range.hi - 1, vrf_slots.end()));
        }
        lines
    })
}

fn board_steps<P: Port>(
    client: &mut Client<P>,
    args: &Args,
    opened: &Opened,
    registry: &mut Registry,
    dir: &Path,
    board_id: [u8; 32],
    pubkey_bytes: [u8; 40],
    range: LeafRange,
    c_max: u64,
    cut_at: Option<Cut>,
) -> Result<Vec<String>, Error> {
    let pk = pubkey_of(&pubkey_bytes);
    let hash = admin::pubkey_hash(&pk);
    let keys = admin::keys(client)?;
    let known = keys.entries.iter().any(|e| e.pubkey_hash == hash);

    if !known {
        if registry.has_arrived(&pubkey_bytes, &board_id) {
            return Err(bad("this board was erased after it took the key"));
        }
        let tree = Tree::open(dir)?;
        let fee = args.fee.map(|address| Fee { address, at: admin::signed_at().max(1) });
        let act = testkey::import_act_from_seeds(&tree, args.key, range, *opened.xmss_seed, *opened.vrf_seed, network_of(args), None, fee)?;
        admin::send(client, &act)?;
        cut(cut_at, Cut::AfterImport)?;
    }

    let keys = admin::keys(client)?;
    if keys.entries.iter().any(|e| e.pubkey_hash == hash) {
        registry.write_arrived(&pubkey_bytes, &board_id)?;
        cut(cut_at, Cut::AfterArrived)?;
    }

    let status = admin::key_status(client, args.key)?;
    if status.pubkey != pk || status.range != range {
        return Err(bad(format!("the board holds another key, or other leaves: {}..{}, not {}..{}", status.range.lo, status.range.hi, range.lo, range.hi)));
    }
    if status.phase == Phase::Cold as u8 {
        admin::recover(client, args.key, c_max, args.fee)?;
        cut(cut_at, Cut::AfterRecover)?;
    } else if status.phase == Phase::Active as u8 && status.ceiling == 0 {
        // started, no ceiling yet
    } else if status.phase == Phase::Active as u8 {
        return Err(bad("this key already has its ceiling on this board: the import is finished, and a second one is refused. If its answer was lost: look with status, then send the registration"));
    } else {
        return Err(bad(format!("the key's phase is {}: pq-import doesn't take it", admin::phase_text(status.phase))));
    }

    let status = admin::key_status(client, args.key)?;
    if status.phase == Phase::Active as u8 && status.ceiling == 0 {
        let source = c_max.checked_add(1).ok_or_else(|| bad("c_max + 1 doesn't fit"))?;
        let target = c_max.checked_add(2).ok_or_else(|| bad("c_max + 2 doesn't fit"))?;
        if status.marks.att_source_min < source || status.marks.att_target_next < target {
            admin::raise(client, args.key, source)?;
            cut(cut_at, Cut::AfterRaise)?;
        }
        // An earlier run may have woken the key with another address; before the ceiling it has signed nothing with it.
        if let Some(address) = args.fee.filter(|&address| status.fee.map(|fee| fee.address) != Some(address)) {
            admin::set_fee(client, args.key, address)?;
        }
        admin::extend(client, args.key, args.ceiling)?;
        cut(cut_at, Cut::AfterExtend)?;
    }

    let status = admin::key_status(client, args.key)?;
    compare_status(&status, &pk, range, args.ceiling, c_max, args.fee)?;
    Ok(print_done(args.key, &status, range))
}
