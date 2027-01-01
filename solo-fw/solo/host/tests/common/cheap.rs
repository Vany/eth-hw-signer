//! A keystore encrypted anew with two pbkdf2 rounds, its checksum right for whatever fields the test gave it.
#![allow(dead_code)]
use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use sha2::{Digest, Sha256};

/// `tweak` changes fields before the checksum is made.
pub fn cheap(base: &str, account: [u8; 32], password: &str, tweak: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut v: serde_json::Value = serde_json::from_str(base).unwrap();
    let salt = v["crypto"]["kdf"]["params"]["salt"].clone();
    v["crypto"]["kdf"] = serde_json::json!({"function": "pbkdf2", "params": {"dklen": 64, "c": 2, "prf": "hmac-sha256", "salt": salt}, "message": ""});
    let salt = hex::decode_salt(v["crypto"]["kdf"]["params"]["salt"].as_str().unwrap());
    let mut dk = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, 2, &mut dk);
    let iv = hex::decode16(v["crypto"]["cipher"]["params"]["iv"].as_str().unwrap());
    let mut msg = account;
    let mut cipher = ctr::Ctr128BE::<Aes256>::new((&dk[..32]).into(), (&iv).into());
    cipher.apply_keystream(&mut msg);
    v["crypto"]["cipher"]["message"] = serde_json::Value::String(hex::encode(&msg));
    tweak(&mut v);
    let parsed_preview = {
        // checksum over the fields as they stand after the tweak, except the checksum itself
        v.clone()
    };
    let iv = hex::decode16(parsed_preview["crypto"]["cipher"]["params"]["iv"].as_str().unwrap());
    let cipher_message = hex::decode32(parsed_preview["crypto"]["cipher"]["message"].as_str().unwrap());
    let pubkey = hex::decode40(parsed_preview["pubkey"].as_str().unwrap());
    let vrf = hex::decode40(parsed_preview["vrf_root"].as_str().unwrap());
    let chain = parsed_preview["chain_id"].as_u64().unwrap() as u32;
    let role = parsed_preview["role"].as_u64().unwrap() as u32;
    let xmss = parsed_preview.get("xmss_log_lifetime").and_then(|n| n.as_u64()).unwrap_or(32) as u32;
    let vrf_b = parsed_preview.get("vrf_log_lifetime").and_then(|n| n.as_u64()).unwrap_or(32) as u32;
    let mut pre = Vec::new();
    pre.extend_from_slice(&dk[32..]);
    pre.extend_from_slice(&iv);
    pre.extend_from_slice(&cipher_message);
    pre.extend_from_slice(&pubkey);
    pre.extend_from_slice(&vrf);
    pre.extend_from_slice(&chain.to_be_bytes());
    pre.extend_from_slice(&role.to_be_bytes());
    pre.extend_from_slice(&xmss.to_be_bytes());
    pre.extend_from_slice(&vrf_b.to_be_bytes());
    v["crypto"]["checksum"]["message"] = serde_json::Value::String(hex::encode(&Sha256::digest(&pre)));
    serde_json::to_string(&v).unwrap()
}

mod hex {
    pub fn encode(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    pub fn decode_salt(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    pub fn decode16(s: &str) -> [u8; 16] {
        decode_salt(s).try_into().unwrap()
    }
    pub fn decode32(s: &str) -> [u8; 32] {
        decode_salt(s).try_into().unwrap()
    }
    pub fn decode40(s: &str) -> [u8; 40] {
        decode_salt(s).try_into().unwrap()
    }
}
