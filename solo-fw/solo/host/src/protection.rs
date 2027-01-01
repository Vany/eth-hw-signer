//! EIP-8559: the signing history of leanXMSS keys. Duplicate object keys are an error; serde_json's Value keeps the last.
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::{hex, unhex};

#[derive(Debug)]
pub enum Error {
    Bad(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Bad(m) => write!(f, "{m}"),
        }
    }
}

fn bad(m: impl Into<String>) -> Error {
    Error::Bad(m.into())
}

/// JSON that refuses a repeated object key, at every object.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "JSON")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Strict(Value::Bool(v)))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Strict(Value::Number(v.into())))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Strict(Value::Number(v.into())))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        Number::from_f64(v).map(|n| Strict(Value::Number(n))).ok_or_else(|| E::custom("a JSON number"))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Strict(Value::String(v.into())))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(Strict(Value::String(v)))
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Strict(Value::Null))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Strict(Value::Null))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Strict(Value::Array(out)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate field {key}")));
            }
            let Strict(v) = map.next_value()?;
            out.insert(key, v);
        }
        Ok(Strict(Value::Object(out)))
    }
}

fn parse_json(text: &str) -> Result<Value, Error> {
    serde_json::from_str::<Strict>(text).map(|s| s.0).map_err(|e| bad(format!("the protection file isn't JSON: {e}")))
}

/// A decimal string of `u64`: no sign, no leading zero, `0` itself allowed.
fn decimal_u64(text: &str, name: &str) -> Result<u64, Error> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) || !text.bytes().all(|c| c.is_ascii_digit()) {
        return Err(bad(format!("{name} isn't a decimal string")));
    }
    text.parse().map_err(|_| bad(format!("{name} doesn't fit 64 bits")))
}

fn decimal_leaf(text: &str, name: &str) -> Result<u32, Error> {
    let n = decimal_u64(text, name)?;
    u32::try_from(n).map_err(|_| bad(format!("{name} is above 2^32 - 1")))
}

/// `0x` required, either case, compared as bytes.
fn hex_prefixed(text: &str, n: usize, name: &str) -> Result<Vec<u8>, Error> {
    let hex = text.strip_prefix("0x").ok_or_else(|| bad(format!("{name} needs a 0x prefix")))?;
    if hex.len() != n * 2 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(bad(format!("{name} isn't {n} bytes of hex")));
    }
    unhex(hex).ok_or_else(|| bad(format!("{name} isn't {n} bytes of hex")))
}

fn obj<'a>(v: &'a Value, name: &str) -> Result<&'a Map<String, Value>, Error> {
    v.as_object().ok_or_else(|| bad(format!("{name} isn't an object")))
}

fn arr<'a>(v: &'a Value, name: &str) -> Result<&'a Vec<Value>, Error> {
    v.as_array().ok_or_else(|| bad(format!("{name} isn't an array")))
}

fn field<'a>(o: &'a Map<String, Value>, name: &str) -> Result<&'a Value, Error> {
    o.get(name).ok_or_else(|| bad(format!("the protection file needs {name}")))
}

fn text_field<'a>(o: &'a Map<String, Value>, name: &str) -> Result<&'a str, Error> {
    field(o, name)?.as_str().ok_or_else(|| bad(format!("{name} isn't text")))
}

/// The field that names the import in the range it adds. EIP-8559 allows other fields beside `first` and `last`.
const IMPORT: &str = "solo_import";

/// The leaves one import took: what it adds to the file, and all it may take for its own when it runs again. An equal
/// range without this import's number is another import's: on another board, or on this one with another registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Taken {
    pub first: u32,
    pub last: u32,
    /// Random, from the import's registry line.
    pub import: [u8; 16],
}

impl Taken {
    fn is(&self, range: &Map<String, Value>) -> bool {
        let has = |name: &str, want: &str| range.get(name).and_then(Value::as_str) == Some(want);
        has("first", &self.first.to_string()) && has("last", &self.last.to_string()) && has(IMPORT, &hex(&self.import))
    }
}

/// One key's history, gathered from every item of that pubkey.
#[derive(Clone, Debug, Default)]
pub struct History {
    pub used: Vec<(u32, u32)>,
    pub highest_source: Option<u64>,
    pub highest_target: Option<u64>,
    pub highest_block_slot: Option<u64>,
}

impl History {
    /// Whether the key has signed duties: a vote or a block, or a used leaf from 2^15 on, where ERC-8570's duty leaves start.
    pub fn did_duties(&self) -> bool {
        let signed = self.highest_source.is_some() || self.highest_target.is_some() || self.highest_block_slot.is_some();
        signed || self.used.iter().any(|&(_, last)| last >= 1 << 15)
    }

    fn take_max(slot: &mut Option<u64>, v: u64) {
        *slot = Some(slot.map_or(v, |h| h.max(v)));
    }
}

/// A protection file as read: the bytes, the JSON, the chain root.
pub struct Loaded {
    path: PathBuf,
    bytes: Vec<u8>,
    value: Value,
    genesis: [u8; 32],
}

/// `except`: a range that is left out.
fn parse_item(item: &Value, except: Option<&Taken>) -> Result<([u8; 40], History), Error> {
    let o = obj(item, "an item")?;
    let pubkey: [u8; 40] = hex_prefixed(text_field(o, "pubkey")?, 40, "pubkey")?.try_into().map_err(|_| bad("pubkey isn't 40 bytes"))?;
    let mut history = History::default();
    for range in arr(field(o, "used_leaf_ranges")?, "used_leaf_ranges")? {
        let r = obj(range, "a used range")?;
        let first = decimal_leaf(text_field(r, "first")?, "first")?;
        let last = decimal_leaf(text_field(r, "last")?, "last")?;
        if first > last {
            return Err(bad("a used range's first is above its last"));
        }
        if !except.is_some_and(|taken| taken.is(r)) {
            history.used.push((first, last));
        }
    }
    for block in arr(field(o, "signed_blocks")?, "signed_blocks")? {
        let b = obj(block, "a signed block")?;
        let slot = decimal_u64(text_field(b, "slot")?, "slot")?;
        History::take_max(&mut history.highest_block_slot, slot);
    }
    for vote in arr(field(o, "signed_attestations")?, "signed_attestations")? {
        let a = obj(vote, "a signed attestation")?;
        let source = decimal_u64(text_field(a, "source_epoch")?, "source_epoch")?;
        let target = decimal_u64(text_field(a, "target_epoch")?, "target_epoch")?;
        History::take_max(&mut history.highest_source, source);
        History::take_max(&mut history.highest_target, target);
    }
    Ok((pubkey, history))
}

fn merge(into: &mut History, other: History) {
    into.used.extend(other.used);
    if let Some(v) = other.highest_source {
        History::take_max(&mut into.highest_source, v);
    }
    if let Some(v) = other.highest_target {
        History::take_max(&mut into.highest_target, v);
    }
    if let Some(v) = other.highest_block_slot {
        History::take_max(&mut into.highest_block_slot, v);
    }
}

impl Loaded {
    /// Reads strictly: version "6", every item parsed. The chain root is compared later, as bytes.
    pub fn read(path: &Path) -> Result<Self, Error> {
        // The file is replaced by a rename later: through a link that would replace the link and leave the file as it was.
        let path = &fs::canonicalize(path).map_err(|e| bad(format!("{}: {e}", path.display())))?;
        let bytes = fs::read(path).map_err(|e| bad(format!("{}: {e}", path.display())))?;
        let text = std::str::from_utf8(&bytes).map_err(|_| bad("the protection file isn't UTF-8"))?;
        let value = parse_json(text)?;
        let root = obj(&value, "the protection file")?;
        let metadata = obj(field(root, "metadata")?, "metadata")?;
        if text_field(metadata, "interchange_format_version")? != "6" {
            return Err(bad("the interchange format version is \"6\""));
        }
        let genesis: [u8; 32] = hex_prefixed(text_field(metadata, "genesis_validators_root")?, 32, "genesis_validators_root")?
            .try_into()
            .map_err(|_| bad("genesis_validators_root isn't 32 bytes"))?;
        for item in arr(field(root, "data")?, "data")? {
            parse_item(item, None)?;
        }
        Ok(Self { path: path.to_path_buf(), bytes, value, genesis })
    }

    pub fn genesis(&self) -> &[u8; 32] {
        &self.genesis
    }

    pub fn check_root(&self, want: &[u8; 32]) -> Result<(), Error> {
        if self.genesis != *want {
            return Err(bad("the protection file's genesis root isn't the chain's"));
        }
        Ok(())
    }

    /// Every item of this pubkey, together, without the range `except`. At least one item is needed.
    pub fn history(&self, pubkey: &[u8; 40], except: Option<&Taken>) -> Result<History, Error> {
        let data = arr(field(obj(&self.value, "the protection file")?, "data")?, "data")?;
        let mut found = None;
        for item in data {
            let (pk, history) = parse_item(item, except)?;
            if pk == *pubkey {
                match &mut found {
                    None => found = Some(history),
                    Some(held) => merge(held, history),
                }
            }
        }
        found.ok_or_else(|| bad("the protection file has no item for this key"))
    }
}

fn first_item_mut<'a>(value: &'a mut Value, pubkey: &[u8; 40]) -> Result<&'a mut Map<String, Value>, Error> {
    let data = value
        .as_object_mut()
        .and_then(|o| o.get_mut("data"))
        .and_then(Value::as_array_mut)
        .ok_or_else(|| bad("the protection file needs data"))?;
    for item in data {
        let Some(o) = item.as_object_mut() else { continue };
        let Some(text) = o.get("pubkey").and_then(Value::as_str) else { continue };
        let Ok(bytes) = hex_prefixed(text, 40, "pubkey") else { continue };
        if bytes == pubkey {
            return Ok(o);
        }
    }
    Err(bad("the protection file has no item for this key"))
}

/// The lock pqkeygen takes on a protection file, `<file>.lock`: held, nobody of us two rewrites the file meanwhile.
pub fn lock(path: &Path) -> Result<File, Error> {
    let path = fs::canonicalize(path).map_err(|e| bad(format!("{}: {e}", path.display())))?;
    let mut name = path.into_os_string();
    name.push(".lock");
    let file = OpenOptions::new().write(true).create(true).truncate(false).open(&name).map_err(|e| bad(format!("{}: {e}", name.display())))?;
    file.try_lock().map_err(|e| bad(format!("{}: another program holds the protection file: {e}", name.display())))?;
    Ok(file)
}

/// Adds the range, with its import's number, to the key's first item unless it is there already. Everything else stays, field order too.
pub fn mark_used(loaded: &Loaded, pubkey: &[u8; 40], taken: &Taken) -> Result<(), Error> {
    let now = fs::read(&loaded.path).map_err(|e| bad(format!("{}: {e}", loaded.path.display())))?;
    if now != loaded.bytes {
        return Err(bad("the protection file changed since it was read"));
    }
    let mut value = loaded.value.clone();
    {
        let item = first_item_mut(&mut value, pubkey)?;
        let ranges = item
            .get_mut("used_leaf_ranges")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| bad("used_leaf_ranges isn't an array"))?;
        if !ranges.iter().filter_map(Value::as_object).any(|range| taken.is(range)) {
            let mut range = Map::new();
            range.insert("first".into(), Value::String(taken.first.to_string()));
            range.insert("last".into(), Value::String(taken.last.to_string()));
            range.insert(IMPORT.into(), Value::String(hex(&taken.import)));
            ranges.push(Value::Object(range));
        }
    }
    let perm = fs::metadata(&loaded.path).map_err(|e| bad(format!("{}: {e}", loaded.path.display())))?.permissions();
    // A name of its own, and only if nothing is there: no neighbour is overwritten and no link followed.
    let mut tmp = loaded.path.clone().into_os_string();
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |t| t.as_nanos());
    tmp.push(format!(".solo-host-{}-{nanos}.new", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let text = serde_json::to_vec_pretty(&value).map_err(|e| bad(format!("the protection file isn't written: {e}")))?;
    let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| bad(format!("{}: {e}", tmp.display())))?;
    let replaced = file
        .write_all(&text)
        .and_then(|()| file.set_permissions(PermissionsExt::from_mode(perm.mode())))
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&tmp, &loaded.path));
    if let Err(e) = replaced {
        let _ = fs::remove_file(&tmp); // ours, and the old file is still whole
        return Err(bad(format!("{}: {e}", loaded.path.display())));
    }
    crate::sync_parent(&loaded.path).map_err(|e| bad(format!("{}: {e}", loaded.path.display())))?;
    let again = Loaded::read(&loaded.path)?;
    if !again.history(pubkey, None)?.used.contains(&(taken.first, taken.last)) {
        return Err(bad("the protection file doesn't hold the range after the write"));
    }
    Ok(())
}
