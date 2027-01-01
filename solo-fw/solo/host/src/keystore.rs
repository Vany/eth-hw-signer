//! ERC-8519: a password-encrypted account seed, and the two seeds expanded from it. Form first, then the password.
use std::fmt;

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use scrypt::Params;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::unhex;

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

/// 1 GiB: the scrypt memory a keystore may ask for.
const SCRYPT_MEM_MAX: u128 = 1 << 30;
/// 16 GiB: the scrypt work a keystore may ask for, 64 times the default.
const SCRYPT_WORK_MAX: u128 = 16 << 30;
const PBKDF2_C_MAX: u32 = 10_000_000;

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

/// The public form of a keystore, after the checks that need no password.
pub struct Parsed {
    kdf: Kdf,
    checksum: [u8; 32],
    iv: [u8; 16],
    cipher_message: [u8; 32],
    pub chain_id: u32,
    pub role: u32,
    pub pubkey: [u8; 40],
    pub vrf_root: Option<[u8; 40]>,
    pub path: String,
    pub xmss_log_lifetime: u8,
    pub vrf_log_lifetime: Option<u8>,
}

enum Kdf {
    Scrypt { n: u32, r: u32, p: u32, salt: Vec<u8> },
    Pbkdf2 { c: u32, salt: Vec<u8> },
}

/// The three seeds, held so that they leave memory wiped.
pub struct Opened {
    pub account_seed: Zeroizing<[u8; 32]>,
    pub xmss_seed: Zeroizing<[u8; 32]>,
    pub vrf_seed: Zeroizing<[u8; 32]>,
}

#[derive(Deserialize)]
struct File {
    crypto: Crypto,
    scheme: String,
    chain_id: u32,
    role: u32,
    pubkey: String,
    path: String,
    uuid: String,
    version: u32,
    #[serde(default)]
    vrf_root: Option<String>,
    #[serde(default, deserialize_with = "present_lifetime")]
    xmss_log_lifetime: Option<u8>,
    #[serde(default, deserialize_with = "present_lifetime")]
    vrf_log_lifetime: Option<u8>,
}

/// Present: a JSON number whose value is an integer 0..=32. Absent is handled by `default`. `null` is an error.
fn present_lifetime<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u8>, D::Error> {
    let n = serde_json::Number::deserialize(d)?;
    lifetime_of(&n).map(Some).map_err(serde::de::Error::custom)
}

#[derive(Deserialize)]
struct Crypto {
    kdf: Module,
    checksum: Module,
    cipher: Module,
}

#[derive(Deserialize)]
struct Module {
    function: String,
    params: serde_json::Value,
    message: String,
}

/// A value like 31.9999999999999999 reads as 32, the nearest `f64`; the checksum then covers 32.
fn lifetime_of(n: &serde_json::Number) -> Result<u8, &'static str> {
    if let Some(u) = n.as_u64() {
        return u8::try_from(u).ok().filter(|&b| b <= 32).ok_or("a log lifetime is an integer 0 to 32");
    }
    if let Some(i) = n.as_i64() {
        return u8::try_from(i).ok().filter(|&b| b <= 32).ok_or("a log lifetime is an integer 0 to 32");
    }
    let Some(f) = n.as_f64() else {
        return Err("a log lifetime is an integer 0 to 32");
    };
    if !f.is_finite() || f.fract() != 0.0 || f < 0.0 || f > 32.0 {
        return Err("a log lifetime is an integer 0 to 32");
    }
    Ok(f as u8)
}

fn bad(m: impl Into<String>) -> Error {
    Error::Bad(m.into())
}

/// Lower-case hex of exactly `n` bytes, no prefix.
fn hex_exact(text: &str, n: usize, name: &str) -> Result<Vec<u8>, Error> {
    if text.len() != n * 2 || !text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(bad(format!("{name} isn't {n} bytes of lower-case hex")));
    }
    unhex(text).ok_or_else(|| bad(format!("{name} isn't {n} bytes of lower-case hex")))
}

fn hex32(text: &str, name: &str) -> Result<[u8; 32], Error> {
    hex_exact(text, 32, name)?.try_into().map_err(|_| bad(format!("{name} isn't 32 bytes of lower-case hex")))
}

fn hex40(text: &str, name: &str) -> Result<[u8; 40], Error> {
    hex_exact(text, 40, name)?.try_into().map_err(|_| bad(format!("{name} isn't 40 bytes of lower-case hex")))
}

fn hex16(text: &str, name: &str) -> Result<[u8; 16], Error> {
    hex_exact(text, 16, name)?.try_into().map_err(|_| bad(format!("{name} isn't 16 bytes of lower-case hex")))
}

fn json_u32(v: &serde_json::Value, name: &str) -> Result<u32, Error> {
    v.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| bad(format!("{name} isn't a whole number that fits 32 bits")))
}

fn json_str<'a>(v: &'a serde_json::Value, name: &str) -> Result<&'a str, Error> {
    v.as_str().ok_or_else(|| bad(format!("{name} isn't text")))
}

/// scrypt costs, checked without overflow and before anything is allocated.
fn scrypt_costs(n: u32, r: u32, p: u32) -> Result<(), Error> {
    if n < 2 || n & (n - 1) != 0 {
        return Err(bad("scrypt n is a power of two above 1"));
    }
    if r == 0 || p == 0 {
        return Err(bad("scrypt r and p are above 0"));
    }
    let (n, r, p) = (u128::from(n), u128::from(r), u128::from(p));
    let mem = 128u128.checked_mul(r).and_then(|x| x.checked_mul(n.checked_add(p)?)).ok_or_else(|| bad("scrypt memory doesn't fit"))?;
    if mem > SCRYPT_MEM_MAX {
        return Err(bad("scrypt memory is above 1 GiB"));
    }
    let work = 128u128.checked_mul(r).and_then(|x| x.checked_mul(n)).and_then(|x| x.checked_mul(p)).ok_or_else(|| bad("scrypt work doesn't fit"))?;
    if work > SCRYPT_WORK_MAX {
        return Err(bad("scrypt work is above 16 GiB"));
    }
    Ok(())
}

fn parse_kdf(module: &Module) -> Result<Kdf, Error> {
    if module.message != "" {
        return Err(bad("the kdf message is empty"));
    }
    let params = module.params.as_object().ok_or_else(|| bad("kdf params aren't an object"))?;
    let dklen = json_u32(params.get("dklen").ok_or_else(|| bad("kdf params need dklen"))?, "dklen")?;
    if dklen != 64 {
        return Err(bad("dklen is 64"));
    }
    let salt = hex_exact(json_str(params.get("salt").ok_or_else(|| bad("kdf params need salt"))?, "salt")?, 32, "salt")?;
    match module.function.as_str() {
        "scrypt" => {
            let n = json_u32(params.get("n").ok_or_else(|| bad("scrypt params need n"))?, "n")?;
            let r = json_u32(params.get("r").ok_or_else(|| bad("scrypt params need r"))?, "r")?;
            let p = json_u32(params.get("p").ok_or_else(|| bad("scrypt params need p"))?, "p")?;
            scrypt_costs(n, r, p)?;
            Ok(Kdf::Scrypt { n, r, p, salt })
        }
        "pbkdf2" => {
            let prf = json_str(params.get("prf").ok_or_else(|| bad("pbkdf2 params need prf"))?, "prf")?;
            if prf != "hmac-sha256" {
                return Err(bad("pbkdf2 prf is hmac-sha256"));
            }
            let c = json_u32(params.get("c").ok_or_else(|| bad("pbkdf2 params need c"))?, "c")?;
            if !(1..=PBKDF2_C_MAX).contains(&c) {
                return Err(bad("pbkdf2 c is 1 to 10000000"));
            }
            Ok(Kdf::Pbkdf2 { c, salt })
        }
        _ => Err(bad("the kdf is scrypt or pbkdf2")),
    }
}

/// The form of the keystore: JSON, required fields, hex, KDF costs. No password yet.
pub fn parse(text: &str) -> Result<Parsed, Error> {
    let file: File = serde_json::from_str(text).map_err(|e| bad(format!("the keystore isn't the form: {e}")))?;
    if file.version != 5 {
        return Err(bad("the keystore version is 5"));
    }
    if file.scheme != "leanxmss" {
        return Err(bad("the scheme is leanxmss"));
    }
    if file.uuid.is_empty() {
        return Err(bad("the keystore needs a uuid"));
    }
    if !(1..1 << 31).contains(&file.chain_id) {
        return Err(bad("chain_id is 1 to 2^31 - 1"));
    }
    if file.role > 1 {
        return Err(bad("role is 0 or 1"));
    }
    let pubkey = hex40(&file.pubkey, "pubkey")?;
    let (vrf_root, vrf_log_lifetime) = if file.role == 0 {
        let root = file.vrf_root.as_deref().ok_or_else(|| bad("a validator keystore needs vrf_root"))?;
        (Some(hex40(root, "vrf_root")?), Some(file.vrf_log_lifetime.unwrap_or(32)))
    } else {
        if file.vrf_root.is_some() || file.vrf_log_lifetime.is_some() {
            return Err(bad("a builder keystore has no vrf_root and no vrf_log_lifetime"));
        }
        (None, None)
    };
    if file.crypto.checksum.function != "sha256" {
        return Err(bad("the checksum function is sha256"));
    }
    if file.crypto.cipher.function != "aes-256-ctr" {
        return Err(bad("the cipher is aes-256-ctr"));
    }
    let checksum = hex32(&file.crypto.checksum.message, "checksum")?;
    let iv = {
        let params = file.crypto.cipher.params.as_object().ok_or_else(|| bad("cipher params aren't an object"))?;
        hex16(json_str(params.get("iv").ok_or_else(|| bad("cipher params need iv"))?, "iv")?, "iv")?
    };
    let cipher_message = hex32(&file.crypto.cipher.message, "cipher message")?;
    if file.crypto.cipher.message.len() != 64 {
        return Err(bad("the cipher message is 32 bytes"));
    }
    Ok(Parsed {
        kdf: parse_kdf(&file.crypto.kdf)?,
        checksum,
        iv,
        cipher_message,
        chain_id: file.chain_id,
        role: file.role,
        pubkey,
        vrf_root,
        path: file.path,
        xmss_log_lifetime: file.xmss_log_lifetime.unwrap_or(32),
        vrf_log_lifetime,
    })
}

/// ERC-2335: NFKD, then without C0, DEL and C1, then UTF-8.
pub fn encode_password(password: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let stripped: String = password.nfkd().filter(|c| !matches!(*c as u32, 0x00..=0x1F | 0x7F..=0x9F)).collect();
    if stripped.is_empty() {
        return Err(bad("the password is empty"));
    }
    Ok(Zeroizing::new(stripped.into_bytes()))
}

/// The password file: its single trailing newline, if any, is dropped. An empty password is an error.
pub fn password_from_file(bytes: &[u8]) -> Result<Zeroizing<String>, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| bad("the password file isn't UTF-8"))?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty() {
        return Err(bad("the password is empty"));
    }
    Ok(Zeroizing::new(text.to_string()))
}

fn derive_key(password: &[u8], kdf: &Kdf) -> Result<Zeroizing<[u8; 64]>, Error> {
    let mut out = Zeroizing::new([0u8; 64]);
    match kdf {
        Kdf::Scrypt { n, r, p, salt } => {
            let log_n = n.trailing_zeros() as u8;
            let params = Params::new(log_n, *r, *p, 64).map_err(|_| bad("scrypt refused the parameters"))?;
            scrypt::scrypt(password, salt, &params, out.as_mut()).map_err(|_| bad("scrypt failed"))?;
        }
        Kdf::Pbkdf2 { c, salt } => {
            pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, *c, out.as_mut());
        }
    }
    Ok(out)
}

fn checksum_ok(dk: &[u8; 64], parsed: &Parsed) -> bool {
    let mut pre = Vec::with_capacity(176);
    pre.extend_from_slice(&dk[32..]);
    pre.extend_from_slice(&parsed.iv);
    pre.extend_from_slice(&parsed.cipher_message);
    pre.extend_from_slice(&parsed.pubkey);
    if let Some(root) = parsed.vrf_root {
        pre.extend_from_slice(&root);
    }
    pre.extend_from_slice(&parsed.chain_id.to_be_bytes());
    pre.extend_from_slice(&parsed.role.to_be_bytes());
    pre.extend_from_slice(&u32::from(parsed.xmss_log_lifetime).to_be_bytes());
    if let Some(b) = parsed.vrf_log_lifetime {
        pre.extend_from_slice(&u32::from(b).to_be_bytes());
    }
    Sha256::digest(&pre).as_slice() == parsed.checksum
}

fn expand(account: &[u8; 32], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let hk = Hkdf::<Sha256>::from_prk(account).map_err(|_| bad("the account seed isn't a PRK"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut()).map_err(|_| bad("HKDF-Expand failed"))?;
    Ok(out)
}

impl Parsed {
    /// Derives the key, checks the checksum, decrypts the account seed, expands the two seeds.
    pub fn open(&self, password: &str) -> Result<Opened, Error> {
        let password = encode_password(password)?;
        let dk = derive_key(&password, &self.kdf)?;
        if !checksum_ok(&dk, self) {
            return Err(bad("the password is wrong or the keystore was changed"));
        }
        let mut seed = Zeroizing::new(self.cipher_message);
        let mut cipher = Aes256Ctr::new((&dk[..32]).into(), (&self.iv).into());
        cipher.apply_keystream(seed.as_mut());
        let xmss_seed = expand(&seed, b"leanXMSS key")?;
        let vrf_seed = expand(&seed, b"VRF key")?;
        Ok(Opened { account_seed: seed, xmss_seed, vrf_seed })
    }

    /// Chain id and role against the caller's, then a nonempty path.
    pub fn check_caller(&self, chain_id: u32, role: u32) -> Result<(), Error> {
        if self.chain_id != chain_id || self.role != role {
            return Err(bad("the keystore's chain id or role isn't the one given"));
        }
        self.check_path()
    }

    /// A nonempty path is `m/5326/3600/<chain>/<role>/<account>/<generation>`, canonical decimal, each below 2^31.
    pub fn check_path(&self) -> Result<(), Error> {
        if self.path.is_empty() {
            return Ok(());
        }
        let parts: Vec<&str> = self.path.split('/').collect();
        if parts.len() != 7 || parts[0] != "m" || parts[1] != "5326" || parts[2] != "3600" {
            return Err(bad("the path isn't m/5326/3600/<chain>/<role>/<account>/<generation>"));
        }
        let nums: Result<Vec<u32>, _> = parts[3..].iter().map(|p| canonical_u31(p)).collect();
        let nums = nums.map_err(|_| bad("the path isn't m/5326/3600/<chain>/<role>/<account>/<generation>"))?;
        if nums[0] != self.chain_id || nums[1] != self.role {
            return Err(bad("the path's chain or role conflicts with the keystore"));
        }
        Ok(())
    }
}

fn canonical_u31(text: &str) -> Result<u32, ()> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) || !text.bytes().all(|c| c.is_ascii_digit()) {
        return Err(());
    }
    let n: u32 = text.parse().map_err(|_| ())?;
    if n >= 1 << 31 {
        return Err(());
    }
    Ok(n)
}

/// `P` of the leanXMSS seed over `0..=2^b-1`.
pub fn public_param(seed: &[u8; 32], b: u8) -> Result<[u8; 20], Error> {
    if !(1..=32).contains(&b) {
        return Err(bad("the XMSS height is 1 to 32"));
    }
    let last = ((1u64 << b) - 1) as u32;
    Ok(lean_xmss::internals::key_values(seed, &(0..=last)).0)
}
