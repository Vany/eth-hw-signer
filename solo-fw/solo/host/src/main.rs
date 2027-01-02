//! The `solo-host` command: a person tries the board with it, including to cheat it. One line per fact, plain words; the
//! exit code is 0 only if everything asked for happened and was checked.
use std::fmt::Display;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

use solo_api::records::{ForkEntry, Network};
use solo_api::seams::DutyKind;
use solo_api::wire::{self, Act, Fee};
use solo_host::link::{Client, SerialPort};
use solo_host::testkey::{self, Tree};
use solo_host::{admin, cheat, duty, hex, link, pop, pqimport, sign, unhex};

/// A failure: an error, or the report of a signature that couldn't be checked (exit code 1 either way).
enum Fail {
    Error(String),
    Unchecked(String),
}

impl From<String> for Fail {
    fn from(m: String) -> Self {
        Fail::Error(m)
    }
}

impl From<&str> for Fail {
    fn from(m: &str) -> Self {
        Fail::Error(m.to_string())
    }
}

impl From<sign::Error> for Fail {
    fn from(e: sign::Error) -> Self {
        match e {
            sign::Error::Unchecked(m) => Fail::Unchecked(m),
            e => Fail::Error(e.to_string()),
        }
    }
}

macro_rules! errors {
    ($($t:ty),*) => {$(
        impl From<$t> for Fail {
            fn from(e: $t) -> Self {
                Fail::Error(e.to_string())
            }
        }
    )*};
}

errors!(link::Error, testkey::Error, admin::Error, pop::Error, pqimport::Error);

/// The arguments after the command: `--name value` taken out one at a time.
struct Args(Vec<String>);

impl Args {
    fn take(&mut self, name: &str) -> Result<Option<String>, String> {
        let Some(at) = self.0.iter().position(|item| item == name) else {
            return Ok(None);
        };
        let value = self.0.get(at + 1).filter(|v| !v.starts_with("--")).cloned().ok_or_else(|| format!("{name} needs a value"))?;
        self.0.drain(at..=at + 1);
        Ok(Some(value))
    }

    fn need<T: FromStr>(&mut self, name: &str) -> Result<T, String>
    where
        T::Err: Display,
    {
        self.take(name)?
            .ok_or_else(|| format!("{name} is needed, with no default"))
            .and_then(|v| v.parse::<T>().map_err(|e| format!("{name} {v}: {e}")))
    }

    fn opt<T: FromStr>(&mut self, name: &str) -> Result<Option<T>, String>
    where
        T::Err: Display,
    {
        self.take(name)?.map(|v| v.parse::<T>().map_err(|e| format!("{name} {v}: {e}"))).transpose()
    }

    fn flag(&mut self, name: &str) -> bool {
        let at = self.0.iter().position(|item| item == name);
        at.is_some_and(|at| {
            self.0.remove(at);
            true
        })
    }

    fn root(&mut self, name: &str) -> Result<Option<[u8; 32]>, String> {
        self.opt::<String>(name)?
            .map(|v| {
                unhex(v.strip_prefix("0x").unwrap_or(&v))
                    .filter(|b| b.len() == 32)
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| format!("{name} {v} isn't 32 bytes of hex"))
            })
            .transpose()
    }

    /// A fee recipient: the error repeats the word, as `admin::fee_address` says it.
    fn fee(&mut self, name: &str) -> Result<Option<[u8; 20]>, String> {
        self.take(name)?.map(|v| admin::fee_address(&v).map_err(|e| e.to_string())).transpose()
    }

    /// The first word that is no option, nor an option's value: the command. Before it, only `--port` may stand.
    fn word(&mut self) -> Option<String> {
        let mut at = 0;
        while at < self.0.len() {
            if self.0[at].starts_with("--") {
                at += 2;
            } else {
                return Some(self.0.remove(at));
            }
        }
        None
    }

    fn done(&self) -> Result<(), String> {
        match self.0.first() {
            Some(item) => Err(format!("unknown argument {item}")),
            None => Ok(()),
        }
    }

    /// The one way to a client. It takes the arguments, so a command has read all of its own by then, and one that is
    /// left over (`--range=2`, a mistyped name) stops here, before the board hears anything.
    fn connect(self, port: &str) -> Result<Client<SerialPort>, Fail> {
        self.done()?;
        Ok(Client::new(SerialPort::open(port).map_err(|e| format!("{port}: {e}"))?)?)
    }
}

const USAGE: &str = "solo-host keygen --name N --b 21..26 --slots A..B --dir D\n\
solo-host --port PATH info | status --key K | keys\n\
solo-host --port PATH provision --board-id-from-serial --slot-ms N --slots-per-epoch N --version HEX\n\
solo-host --port PATH import --key K --dir D (--ceiling E [--range 1|2|3] | --cold --range 1|2|3) [--fee ADDRESS] [--genesis-root HEX --chain-id N --genesis-time UNIX] | attest | block | prefs [--fee ADDRESS] | ptc | envelope [--fee ADDRESS] [--root HEX] --key K --dir D [..]\n\
block signs a made-up block; the network would refuse it\n\
solo-host --port PATH extend --key K --epoch E | set-fee --key K --fee ADDRESS | wipe | reset | cheat --key K --dir D\n\
solo-host --port PATH recover --key K --c-max E [--fee ADDRESS] | release (--dir D | --hash HEX) | raise --key K --epoch E\n\
solo-host --port PATH pop --key K --dir D --chain-id N --bls HEX --threshold ETH --out FILE\n\
solo-host pop-check --file F --dir D --chain-id N --bls HEX --threshold ETH\n\
solo-host --port PATH pq-import --key K --keystore F --protection F --password-file F --chain-id N --genesis-root HEX --genesis-time N --registry F [--new-registry] --dir D --ceiling E [--fee A] --trial-key [--from-stopped-signer]\n\
pq-import takes a key of height 21 to 26, or a full one of 32 with its .xmsscache and .vrfcache beside the keystore\n\
two boards must never get the same range of one key: each copy holds its own, 1, 2 or 3\n\
ADDRESS is a fee recipient: 40 hex digits in either case, 0x allowed before them\n\
--c-max is the highest epoch ever given to --ceiling or extend for this key on any board: too low a number lets two boards vote against each other\n\
raise --epoch E: going back to a board that still holds the key active, E is one above the highest ceiling ever given for it on any board";

/// Printed under an address the command line gave: the checksum form isn't checked.
const CHECK_ADDRESS: &str = "check it digit by digit: a wrong address loses the fees";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(args) {
        Ok((lines, code)) => {
            lines.iter().for_each(|line| println!("{line}"));
            ExitCode::from(code)
        }
        Err(Fail::Error(m)) => {
            eprintln!("error: {m}");
            ExitCode::from(1)
        }
        Err(Fail::Unchecked(m)) => {
            println!("{m}");
            ExitCode::from(1)
        }
    }
}

/// The lines to print and the exit code.
fn run(args: Vec<String>) -> Result<(Vec<String>, u8), Fail> {
    let mut args = Args(args);
    let Some(command) = args.word() else {
        return Err(USAGE.to_string().into());
    };
    if command == "keygen" {
        return Ok((keygen(args)?, 0));
    }
    if command == "pop-check" {
        return Ok((pop_check_cmd(args)?, 0));
    }
    let port: String = args.need("--port")?;
    let lines = match command.as_str() {
        "info" => info(args, &port)?,
        "status" => status(args, &port)?,
        "provision" => provision(args, &port)?,
        "import" => import(args, &port)?,
        "attest" | "block" | "prefs" | "ptc" => return duty_command(args, &port, &command),
        "envelope" => envelope_command(args, &port)?,
        "extend" => extend(args, &port)?,
        "set-fee" => set_fee(args, &port)?,
        "keys" => keys(args, &port)?,
        "recover" => recover(args, &port)?,
        "release" => release(args, &port)?,
        "raise" => raise(args, &port)?,
        "wipe" => wipe(args, &port)?,
        "reset" => reset(args, &port)?,
        "cheat" => return cheat_command(args, &port),
        "pop" => pop_cmd(args, &port)?,
        "pq-import" => pq_import(args, &port)?,
        _ => return Err(USAGE.to_string().into()),
    };
    Ok((lines, 0))
}

fn keygen(mut args: Args) -> Result<Vec<String>, Fail> {
    let name: String = args.need("--name")?;
    let b: u8 = args.need("--b")?;
    // The library also builds 10, for the tests; a board's duties start at leaf 2^20.
    if !(21..=26).contains(&b) {
        return Err(format!("--b {b}: the command line takes 21 to 26").into());
    }
    let dir: PathBuf = args.need("--dir")?;
    let slots: String = args.need("--slots")?;
    let (first, last) = slots
        .split_once("..")
        .and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)))
        .ok_or_else(|| format!("--slots {slots} isn't first..last"))?;
    args.done()?;
    testkey::keygen(&dir, &name, b, first..=last)?;
    let tree = Tree::open(&dir)?;
    let mut lines = vec![
        format!("test key {name} written to {}", dir.display()),
        format!("b {}", tree.b()),
        format!("pubkey {}", hex(&testkey::pubkey_bytes(tree.pubkey()))),
        format!("vrf_root {}", hex(tree.vrf_root())),
        format!("vrf_slots {}..={}", tree.vrf_slots().start(), tree.vrf_slots().end()),
        "a public test key: for trying a board, never for anything else".to_string(),
    ];
    for (i, range) in tree.ranges().into_iter().flatten().enumerate() {
        lines.push(format!("range {} {} {}", i + 1, range.lo, range.hi));
    }
    lines.push("two boards must never get the same range of one key".to_string());
    Ok(lines)
}

fn info(args: Args, port: &str) -> Result<Vec<String>, Fail> {
    let mut client = args.connect(port)?;
    let text = String::from_utf8(client.call(wire::INFO, &[])?).map_err(|_| "INFO isn't text".to_string())?;
    Ok(text.lines().map(str::to_string).collect())
}

fn status(mut args: Args, port: &str) -> Result<Vec<String>, Fail> {
    let key: u8 = args.need("--key")?;
    let status = admin::key_status(&mut args.connect(port)?, key)?;
    let phase = admin::phase_text(status.phase);
    let board = ["awaiting provisioning", "ready", "frozen", "factory"].get(usize::from(status.board)).copied().unwrap_or("unknown");
    let open = status.open.map_or_else(|| "no open entry".to_string(), |e| format!("open entry at leaf {e}"));
    let fee = match status.fee {
        Some(fee) => format!("fee recipient {} (set {})", admin::address_text(&fee.address), fee.at),
        None => "fee recipient none: signs no proposer preferences and no payload envelope".to_string(),
    };
    let mut lines = vec![
        format!("next_leaf {}", status.next_leaf),
        open,
        format!("{} whole tokens", status.tokens),
        format!("{} anomalies past the base", status.anomalies),
        format!("{} cap refusals since start", status.cap_refusals),
        format!("phase {phase}"),
        format!("board {board}"),
    ];
    lines.extend(admin::marks_lines(&status.marks));
    lines.extend([
        format!("pubkey {}", hex(&testkey::pubkey_bytes(&status.pubkey))),
        format!("ceiling {} (0: signs nothing)", status.ceiling),
        format!("s_in {}", status.s_in),
        fee,
        format!("b {}", status.b),
        format!("leaf range {}..{}", status.range.lo, status.range.hi),
        format!("{} leaves left in the range", sign::leaves_left(&status)),
        format!("{} of 4 tries for the proof of possession used", status.occasional_len),
    ]);
    Ok(lines)
}

fn provision(mut args: Args, port: &str) -> Result<Vec<String>, Fail> {
    if !args.flag("--board-id-from-serial") {
        return Err("provision needs --board-id-from-serial: the board id is SHAKE256 of the serial INFO prints".into());
    }
    let slot_ms: u32 = args.need("--slot-ms")?;
    let slots_per_epoch: u32 = args.need("--slots-per-epoch")?;
    let version_hex: String = args.need("--version")?;
    let version: [u8; 4] = unhex(&version_hex).filter(|v| v.len() == 4).and_then(|v| v.try_into().ok()).ok_or("--version is 4 bytes of hex")?;
    let before_fork = args.flag("--before-fork");
    let genesis = ForkEntry { epoch: 0, version, slot_ms, slots_per_epoch, pq: !before_fork };
    let id = admin::provision(&mut args.connect(port)?, genesis)?;
    let pq = if before_fork { "pq unset" } else { "pq set" };
    let mut lines = vec![
        format!("provisioned; board id {}", hex(&id)),
        format!("genesis entry at epoch 0: version {version_hex}, slot {slot_ms} ms, {slots_per_epoch} slots per epoch, {pq}"),
        "no key can sign before its import gives it a ceiling".to_string(),
        "a test network: the admin is the test admin, the authorization empty".to_string(),
    ];
    if before_fork {
        lines.push("this board signs no duty".to_string());
    }
    Ok(lines)
}

fn pop_args(args: &mut Args) -> Result<(PathBuf, u64, [u8; 48], u16), Fail> {
    let dir: PathBuf = args.need("--dir")?;
    let chain_id: u64 = args.need("--chain-id")?;
    let bls = pop::bls_of(&args.need::<String>("--bls")?)?;
    let threshold = pop::threshold_of(args.need("--threshold")?)?;
    Ok((dir, chain_id, bls, threshold))
}

fn pq_import(mut args: Args, port: &str) -> Result<Vec<String>, Fail> {
    let parsed = pqimport::Args {
        key: args.need("--key")?,
        keystore: args.need("--keystore")?,
        protection: args.need("--protection")?,
        password_file: args.need("--password-file")?,
        chain_id: args.need("--chain-id")?,
        genesis_root: args.root("--genesis-root")?.ok_or("--genesis-root is needed, with no default")?,
        genesis_time: args.need("--genesis-time")?,
        registry: args.need("--registry")?,
        new_registry: args.flag("--new-registry"),
        dir: args.need("--dir")?,
        ceiling: args.need("--ceiling")?,
        fee: args.fee("--fee")?,
        trial_key: args.flag("--trial-key"),
        from_stopped_signer: args.flag("--from-stopped-signer"),
        window: testkey::Window::default(),
    };
    let mut client = args.connect(port)?;
    Ok(pqimport::run(&mut client, &parsed, admin::signed_at(), None)?)
}

fn pop_cmd(mut args: Args, port: &str) -> Result<Vec<String>, Fail> {
    let key: u8 = args.need("--key")?;
    let (dir, chain_id, bls, threshold) = pop_args(&mut args)?;
    let out: PathBuf = args.need("--out")?;
    if out.exists() {
        return Err(format!("{} exists", out.display()).into());
    }
    let tree = Tree::open(&dir)?;
    pop::pop(&mut args.connect(port)?, &tree, key, chain_id, bls, threshold, &out)?;
    Ok(vec![format!("wrote {}", out.display()), "the request verifies under the directory's pubkey".to_string()])
}

fn pop_check_cmd(mut args: Args) -> Result<Vec<String>, Fail> {
    let file: PathBuf = args.need("--file")?;
    let (dir, chain_id, bls, threshold) = pop_args(&mut args)?;
    args.done()?;
    let tree = Tree::open(&dir)?;
    pop::pop_check(&file, &tree, chain_id, bls, threshold)?;
    Ok(vec!["the request matches the directory and the arguments, and the proof verifies".to_string()])
}

/// The network an import binds the key to: all three, or none for the test network. The board refuses mainnet's root.
fn network_args(args: &mut Args) -> Result<Option<Network>, String> {
    match (args.root("--genesis-root")?, args.opt("--chain-id")?, args.opt("--genesis-time")?) {
        (Some(genesis_validators_root), Some(chain_id), Some(genesis_time)) => Ok(Some(Network { genesis_validators_root, chain_id, genesis_time })),
        (None, None, None) => Ok(None),
        _ => Err("--genesis-root, --chain-id and --genesis-time go together: without them the key is bound to the test network".into()),
    }
}

/// The import act bound to the given network, or left on the test network.
fn on_network(mut act: Act, given: Option<Network>) -> Act {
    if let (Some(given), Act::ImportTestKey { network, .. }) = (given, &mut act) {
        *network = given;
    }
    act
}

fn network_line(n: &Network) -> String {
    format!("bound to genesis root {}, chain id {}, genesis time {}", hex(&n.genesis_validators_root), n.chain_id, n.genesis_time)
}

fn import(mut args: Args, port: &str) -> Result<Vec<String>, Fail> {
    let key: u8 = args.need("--key")?;
    let dir: PathBuf = args.need("--dir")?;
    let cold = args.flag("--cold");
    // A sleeping copy has no ceiling, and has to name its range: the default is range 1, which the first board has,
    // and two boards at one leaf break the key. Both mistakes stop before the port is opened.
    let ceiling = args.opt::<u64>("--ceiling")?;
    let which = args.opt::<u8>("--range")?;
    let (ceiling, which) = match (cold, ceiling, which) {
        (true, Some(_), _) => return Err("--cold takes no --ceiling: a sleeping copy has none until recover".to_string().into()),
        (true, None, None) => return Err("--cold needs --range: the default is range 1, which the first board has, and two boards at one leaf break the key".to_string().into()),
        (true, None, Some(which)) => (None, which),
        (false, None, _) => return Err("--ceiling is needed, with no default".to_string().into()),
        (false, Some(ceiling), which) => (Some(ceiling), which.unwrap_or(1)),
    };
    let address = args.fee("--fee")?;
    let tree = Tree::open(&dir)?;
    let range = tree.range(which)?;
    // The time is read before the act is sent, so that it is never later than the order's own signing time.
    let fee = address.map(|address| Fee { address, at: admin::signed_at() });
    let act = on_network(tree.import_act(key, which, ceiling, fee)?, network_args(&mut args)?);
    let bound = match &act {
        Act::ImportTestKey { network, .. } => network_line(network),
        _ => return Err("import built another act".to_string().into()),
    };
    admin::send(&mut args.connect(port)?, &act)?;
    let mut lines = vec![
        format!("test key {} imported as key {key}{}", tree.name(), if cold { ", a sleeping copy" } else { "" }),
        format!("range {which}: leaves {}..{}; the range must not be one another board has", range.lo, range.hi),
        bound,
    ];
    match ceiling {
        Some(ceiling) => lines.push(format!("ceiling {ceiling}: it signs nothing for a later epoch")),
        None => lines.push("this copy signs nothing until recover".to_string()),
    }
    lines.extend([
        format!("pubkey {}", hex(&testkey::pubkey_bytes(tree.pubkey()))),
        format!("b {}", tree.b()),
        format!("vrf_root {}", hex(tree.vrf_root())),
    ]);
    match fee {
        Some(fee) => lines.push(format!("fee recipient {}", admin::address_text(&fee.address))),
        None => lines.push("the key signs no proposer preferences and no payload envelope until set-fee --key K --fee ADDRESS names its fee recipient".to_string()),
    }
    if address.is_some() {
        lines.push(CHECK_ADDRESS.to_string());
    }
    Ok(lines)
}

/// `keys`: the board's schedule with its hash, then its tombstones.
fn keys(args: Args, port: &str) -> Result<Vec<String>, Fail> {
    let keys = admin::keys(&mut args.connect(port)?)?;
    Ok(admin::keys_lines(&keys))
}

fn recover(mut args: Args, port: &str) -> Result<Vec<String>, Fail> {
    let key: u8 = args.need("--key")?;
    let c_max: u64 = args.need("--c-max")?;
    let address = args.fee("--fee")?;
    let mut lines = admin::recover(&mut args.connect(port)?, key, c_max, address)?;
    if address.is_some() {
        lines.push(CHECK_ADDRESS.to_string());
    }
    Ok(lines)
}

/// `release`: the key by the hash of its directory's public key, or by the hash itself.
fn release(mut args: Args, port: &str) -> Result<Vec<String>, Fail> {
    let dir: Option<PathBuf> = args.opt("--dir")?;
    let hash = match (args.root("--hash")?, dir) {
        (Some(hash), None) => hash,
        (None, Some(dir)) => admin::pubkey_hash(&Tree::open(&dir)?.pubkey()),
        (Some(_), Some(_)) => return Err("--hash or --dir, not both".to_string().into()),
        (None, None) => return Err("release needs --hash HEX, or --dir D for the hash of the directory's public key".to_string().into()),
    };
    Ok(admin::release(&mut args.connect(port)?, hash)?)
}

fn raise(mut args: Args, port: &str) -> Result<Vec<String>, Fail> {
    let key: u8 = args.need("--key")?;
    let epoch: u64 = args.need("--epoch")?;
    Ok(admin::raise(&mut args.connect(port)?, key, epoch)?)
}

fn extend(mut args: Args, port: &str) -> Result<Vec<String>, Fail> {
    let key: u8 = args.need("--key")?;
    let epoch: u64 = args.need("--epoch")?;
    admin::extend(&mut args.connect(port)?, key, epoch)?;
    Ok(vec![format!("key {key} may sign up to epoch {epoch}")])
}

/// `set-fee`: the address as the board shows it after the act, which must be the one sent.
fn set_fee(mut args: Args, port: &str) -> Result<Vec<String>, Fail> {
    let key: u8 = args.need("--key")?;
    let address = args.fee("--fee")?.ok_or("--fee is needed, with no default")?;
    let fee = admin::set_fee(&mut args.connect(port)?, key, address)?;
    Ok(vec![format!("fee recipient {} (set {})", admin::address_text(&fee.address), fee.at), CHECK_ADDRESS.to_string()])
}

fn wipe(args: Args, port: &str) -> Result<Vec<String>, Fail> {
    admin::send(&mut args.connect(port)?, &admin::wipe_act())?;
    Ok(vec!["the board is wiped; it takes only the test admin again".to_string()])
}

fn reset(args: Args, port: &str) -> Result<Vec<String>, Fail> {
    args.connect(port)?.call(wire::RESET, &[])?;
    link::wait_for_port(port, link::PORT_RETURN).map_err(|e| e.to_string())?;
    Ok(vec!["the board reset; the port came back".to_string()])
}

/// One duty: the body from the numbers and the root, then `sign`, which verifies before it returns. A preference
/// pays the address given with `--fee`, or else the one the board shows (§7.1).
fn duty_command(mut args: Args, port: &str, command: &str) -> Result<(Vec<String>, u8), Fail> {
    let key: u8 = args.need("--key")?;
    let dir: PathBuf = args.need("--dir")?;
    let tree = Tree::open(&dir)?;
    let (kind, body, fee, given, mut client) = if command == "prefs" {
        let (slot, given) = prefs_args(&mut args)?;
        let mut client = args.connect(port)?;
        let address = duty::prefs_address(&mut client, &tree, key, given)?;
        let kind = DutyKind::ProposerPreferences as u8;
        let body = duty::preferences_body(slot, &duty::slot_root(kind, slot), &address).to_vec();
        (kind, body, Some(address), given, client)
    } else {
        let (kind, body) = duty_body(&mut args, &tree, command)?;
        (kind, body, None, None, args.connect(port)?)
    };
    let (signed, written) = if command == "block" {
        duty::sign_block(&mut client, &tree, key, &body)?
    } else {
        (sign::sign(&mut client, &tree, key, kind, &body).map_err(|e| match (Fail::from(e), fee) {
            // A refusal has to say which address was refused; other errors get the same words, true before a request too.
            (Fail::Error(m), Some(address)) => Fail::Error(format!("{m}; the fee recipient for this request is {}", admin::address_text(&address))),
            (fail, _) => fail,
        })?, Ok(()))
    };
    let mut lines = vec![
        format!("signed leaf {}: the signature verifies under the key's public key", signed.e),
        "checked against the message the board returned, not against the duty asked for".to_string(),
        format!("message {}", hex(&signed.m)),
        format!("signature {}", hex(&signed.signature)),
    ];
    if signed.reveal.is_some() {
        lines.push("the reveal verifies under the key's VRF root".to_string());
    }
    if let Some(address) = fee {
        lines.push(format!("fee recipient {}", admin::address_text(&address)));
        if given.is_some() {
            lines.push(CHECK_ADDRESS.to_string());
        }
    }
    match written {
        Ok(()) => Ok((lines, 0)),
        Err(why) => {
            lines.push(format!("the block is signed, but last-block.bin may not be written: {why}; run the same block command again before envelope"));
            Ok((lines, 1))
        }
    }
}

/// A preference's slot and the address given with `--fee`. It has no root of its own to choose, so `--root` stays an
/// unknown argument there.
fn prefs_args(args: &mut Args) -> Result<(u64, Option<[u8; 20]>), String> {
    Ok((args.need("--slot")?, args.fee("--fee")?))
}

/// `envelope`: last-block.bin, the address as `prefs`, the other fields from the root, then `sign`.
fn envelope_command(mut args: Args, port: &str) -> Result<Vec<String>, Fail> {
    let key: u8 = args.need("--key")?;
    let dir: PathBuf = args.need("--dir")?;
    let given = args.fee("--fee")?;
    let root = args.root("--root")?;
    let tree = Tree::open(&dir)?;
    duty::read_last_block(&dir)?; // a missing block is said before a missing board
    let mut client = args.connect(port)?;
    let (signed, address) = duty::sign_envelope(&mut client, &tree, key, given, root)?;
    let mut lines = vec![
        format!("signed leaf {}: the signature verifies under the key's public key", signed.e),
        "checked against the message the board returned, not against the duty asked for".to_string(),
        format!("message {}", hex(&signed.m)),
        format!("signature {}", hex(&signed.signature)),
        format!("fee recipient {}", admin::address_text(&address)),
    ];
    if given.is_some() {
        lines.push(CHECK_ADDRESS.to_string());
    }
    Ok(lines)
}

/// The kind and body of every duty but a preference, whose body needs the board's address.
fn duty_body(args: &mut Args, tree: &Tree, command: &str) -> Result<(u8, Vec<u8>), Fail> {
    let spe: u64 = args.opt("--slots-per-epoch")?.unwrap_or(32);
    let root = args.root("--root")?;
    Ok(match command {
        "attest" => {
            let (source, target): (u64, u64) = (args.need("--source")?, args.need("--target")?);
            let root = root.unwrap_or_else(|| duty::attestation_root(source, target));
            let slot = target.checked_mul(spe).ok_or("target epoch x slots per epoch doesn't fit 64 bits")?;
            (DutyKind::Attestation as u8, duty::attestation_body(slot, source, target, &root).to_vec())
        }
        "block" => {
            let slot: u64 = args.need("--slot")?;
            let root = root.unwrap_or_else(|| duty::slot_root(DutyKind::Block as u8, slot));
            let upper = tree.upper(u32::try_from(slot).map_err(|_| "the slot is above 2^32 - 1")?)?;
            let (old_mix, nodes) = duty::made_up_mix_and_nodes(&root);
            (DutyKind::Block as u8, duty::block_body(slot, &root, &old_mix, &nodes, &upper).to_vec())
        }
        _ => {
            let slot: u64 = args.need("--slot")?;
            let kind = DutyKind::PayloadAttestation as u8;
            (kind, duty::payload_attestation_body(slot, &root.unwrap_or_else(|| duty::slot_root(kind, slot))).to_vec())
        }
    })
}

/// `cheat`: one line per attempt, then the count; the exit code is 0 only if all are `held`.
fn cheat_command(mut args: Args, port: &str) -> Result<(Vec<String>, u8), Fail> {
    let key: u8 = args.need("--key")?;
    let dir: PathBuf = args.need("--dir")?;
    let tree = Tree::open(&dir)?;
    let spe: u64 = args.opt("--slots-per-epoch")?.unwrap_or(32);
    let path = port.to_string();
    let mut reopen = || -> Result<Client<SerialPort>, link::Error> {
        link::wait_for_port(&path, link::PORT_RETURN).map_err(link::Error::Port)?;
        Client::new(SerialPort::open(&path).map_err(link::Error::Port)?)
    };
    let report = cheat::cheat(&mut args.connect(port)?, &tree, key, spe, &mut reopen)?;
    let mut lines = report.lines.clone();
    lines.push(format!("held {}, broken {}, unclear {}", report.held, report.broken, report.unclear));
    Ok((lines, report.exit_code()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Args {
        Args(line.split(' ').map(str::to_string).collect())
    }

    /// `--root` is `beacon_block_root` in kinds 0 and 3; without it, the duty's own. For a block it is the seed of
    /// the made-up fields, and doesn't appear in the body as it stands. A preference takes a slot and an address, no root.
    #[test]
    fn a_given_root_reaches_the_body_or_is_refused() {
        let dir = std::env::temp_dir().join(format!("solo-host-root-{}", std::process::id()));
        testkey::keygen(&dir, "root", 10, 0..=4095).unwrap();
        let tree = Tree::open(&dir).unwrap();
        let root = "ab".repeat(32);
        for (command, numbers, at) in [("attest", "--source 1 --target 3", Some(16)), ("block", "--slot 5", None), ("ptc", "--slot 5", Some(0))] {
            let body = |line: &str| {
                let mut args = args(line);
                let body = duty_body(&mut args, &tree, command).ok().expect("a body").1;
                assert!(args.done().is_ok());
                body
            };
            let (given, own) = (body(&format!("{numbers} --root {root}")), body(numbers));
            assert_ne!(given, own, "{command}");
            assert!(at.is_none_or(|at| given[at..at + 32] == [0xab; 32]), "{command}");
        }
        let mut prefs = args(&format!("--slot 5 --fee 0x{} --root {root}", "11".repeat(20)));
        assert_eq!(prefs_args(&mut prefs), Ok((5, Some([0x11; 20]))));
        assert_eq!(prefs.done(), Err("unknown argument --root".into()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// All three network options reach the import act, none leaves the test network, and a part of them is refused.
    #[test]
    fn an_import_is_bound_to_the_given_network() {
        let own = Network { genesis_validators_root: [1; 32], chain_id: 2, genesis_time: 3 };
        // By hand: a tree small enough for a test has no leaf ranges.
        let act = || Act::ImportTestKey {
            key: 0, b: 21, range: solo_api::records::LeafRange { lo: 0, hi: 1 }, pubkey: solo_api::PublicKey { p: [0; 20], root: [0; 20] }, vrf_root: [0; 40],
            seed: [0; 32], vrf_seed: [0; 32], network: own, path: [[0; 20]; 32], ceiling: 9, fee: None, cold: false,
        };
        let bound = |line: Option<&str>| {
            let mut args = line.map_or(Args(Vec::new()), args);
            let given = network_args(&mut args)?;
            assert!(args.done().is_ok(), "{line:?}");
            match on_network(act(), given) {
                Act::ImportTestKey { network, .. } => Ok(network_line(&network)),
                _ => Err("another act".to_string()),
            }
        };
        let (root, chain, time) = (format!("--genesis-root 0x{}", "ab".repeat(32)), "--chain-id 5", "--genesis-time 77");
        let want = format!("bound to genesis root {}, chain id 5, genesis time 77", "ab".repeat(32));
        assert_eq!(bound(Some(&format!("{root} {chain} {time}"))), Ok(want));
        assert_eq!(bound(None), Ok(network_line(&own)));
        for part in [format!("{root} {chain}"), format!("{root} {time}"), format!("{chain} {time}")] {
            assert!(bound(Some(&part)).is_err(), "{part}");
        }
    }
}
