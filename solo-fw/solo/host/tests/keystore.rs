//! ERC-8519: the two validator vectors, the builder refused for its role, each refusal, and every checksum field.
use std::fs;
use std::path::Path;

#[path = "common/cheap.rs"]
mod cheap;
use cheap::cheap;
use solo_host::keystore::{self, parse};

const PASSWORD: &str = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑";
const ACCOUNT: [u8; 32] = [
    0xee, 0x1d, 0x40, 0x06, 0x6f, 0x53, 0xbd, 0x0d, 0x20, 0xa8, 0x8a, 0xb5, 0x7c, 0x12, 0x80, 0xde, 0x92, 0x66, 0x43, 0x10, 0xe9, 0xd7,
    0x61, 0xcb, 0xbd, 0xae, 0xca, 0x74, 0xa4, 0xf4, 0x23, 0xee,
];
const XMSS: [u8; 32] = [
    0xba, 0x3b, 0x36, 0x67, 0x7a, 0xbd, 0x2e, 0x43, 0xea, 0x74, 0x5c, 0xe0, 0xe5, 0xed, 0xb2, 0x13, 0xf3, 0x0e, 0xd7, 0xd9, 0xe5, 0x7d,
    0x12, 0xaf, 0x13, 0x10, 0x8b, 0xfc, 0xa6, 0x6f, 0x41, 0x43,
];
const VRF: [u8; 32] = [
    0xe1, 0x51, 0x9a, 0x65, 0xee, 0x50, 0xba, 0xa9, 0xd4, 0x50, 0xc0, 0x11, 0x34, 0x8c, 0xc3, 0x56, 0x76, 0xa1, 0x72, 0xde, 0x94, 0x1b,
    0x5f, 0x38, 0xb6, 0x27, 0xe1, 0x04, 0x00, 0x1e, 0xde, 0x12,
];

fn fixture(name: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pqkeygen").join(name)).unwrap()
}

fn seeds_of(text: &str) {
    let parsed = parse(text).expect("the form");
    let opened = parsed.open(PASSWORD).expect("the password");
    assert_eq!(&*opened.account_seed, &ACCOUNT);
    assert_eq!(&*opened.xmss_seed, &XMSS);
    assert_eq!(&*opened.vrf_seed, &VRF);
}

#[test]
fn both_validator_vectors_give_the_seeds_of_the_text() {
    seeds_of(&fixture("erc8519-scrypt.json"));
    seeds_of(&fixture("erc8519-pbkdf2.json"));
}

#[test]
fn the_builder_vector_is_refused_for_its_role() {
    let parsed = parse(&fixture("erc8519-builder.json")).expect("the form");
    parsed.open(PASSWORD).expect("the password");
    let err = parsed.check_caller(1, 0).unwrap_err().to_string();
    assert!(err.contains("chain id or role"), "{err}");
}

fn refused(text: &str) -> String {
    parse(text).err().map(|e| e.to_string()).or_else(|| {
        let p = parse(text).ok()?;
        p.open(PASSWORD).err().map(|e| e.to_string())
    }).unwrap_or_else(|| "accepted".into())
}

fn mutate(base: &str, from: &str, to: &str) -> String {
    assert!(base.contains(from), "missing {from}");
    base.replacen(from, to, 1)
}

#[test]
fn form_refusals() {
    let base = fixture("erc8519-pbkdf2.json");
    assert!(refused(&mutate(&base, "\"version\": 5", "\"version\": 4")).contains("version"));
    assert!(refused(&mutate(&base, "\"scheme\": \"leanxmss\"", "\"scheme\": \"other\"")).contains("scheme"));
    assert!(refused(&mutate(&base, "\"dklen\": 64", "\"dklen\": 32")).contains("dklen"));
    assert!(refused(&mutate(&base, "\"prf\": \"hmac-sha256\"", "\"prf\": \"hmac-sha512\"")).contains("hmac-sha256"));
    assert!(refused(&mutate(&base, "\"c\": 262144", "\"c\": 0")).contains("pbkdf2 c"));
    assert!(refused(&mutate(&base, "\"c\": 262144", "\"c\": 10000001")).contains("pbkdf2 c"));
    assert!(refused(&mutate(&base, "aes-256-ctr", "aes-128-ctr")).contains("aes-256-ctr"));
    assert!(refused(&mutate(&base, "\"function\": \"sha256\"", "\"function\": \"sha512\"")).contains("sha256"));
    assert!(refused(&mutate(&base, "9e52c11a7896584fcb7adced787c1b07", "9e52c11a7896584fcb7adced787c1b")).contains("iv"));
    assert!(refused(&mutate(&base, "1351dd9ec0b3b38451fb2873e62caea09e200ec01c9f2fb8243dd27c6ada90bb", "1351dd9ec0b3b38451fb2873e62caea09e200ec01c9f2fb8243dd27c6ada90")).contains("cipher message"));
    assert!(refused(&mutate(&base, "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f", "A0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f")).contains("pubkey"));
    let no_vrf = base.replace("    \"vrf_root\": \"52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f\",\n", "");
    assert!(refused(&no_vrf).contains("vrf_root"));
    assert!(refused(&mutate(&base, "\"role\": 0", "\"role\": 2")).contains("role"));
    assert!(refused(&mutate(&base, "\"chain_id\": 1", "\"chain_id\": 0")).contains("chain_id"));
}

#[test]
fn scrypt_cost_refusals() {
    let base = fixture("erc8519-scrypt.json");
    assert!(parse(&mutate(&base, "\"n\": 262144", "\"n\": 3")).err().unwrap().to_string().contains("power of two"));
    assert!(parse(&mutate(&base, "\"n\": 262144", "\"n\": 1")).err().unwrap().to_string().contains("power of two"));
    // 128 * 8 * (2^20 + 1) is just above 1 GiB.
    assert!(parse(&mutate(&base, "\"n\": 262144", "\"n\": 1048576")).err().unwrap().to_string().contains("1 GiB"));
}

#[test]
fn lifetime_forms() {
    let base = fixture("erc8519-pbkdf2.json");
    for ok in ["32", "32.0", "3.2e1"] {
        let text = base.replacen("\"version\": 5", &format!("\"xmss_log_lifetime\": {ok},\n    \"version\": 5"), 1);
        parse(&text).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for bad in ["null", "\"32\"", "31.5", "true", "-1", "33"] {
        let text = base.replacen("\"version\": 5", &format!("\"xmss_log_lifetime\": {bad},\n    \"version\": 5"), 1);
        assert!(parse(&text).is_err(), "{bad}");
    }
}

#[test]
fn password_and_path_refusals() {
    let parsed = parse(&fixture("erc8519-pbkdf2.json")).unwrap();
    let err = parsed.open("wrong").err().unwrap().to_string();
    assert!(err.contains("password is wrong or the keystore was changed"), "{err}");
    assert!(parsed.open("").err().unwrap().to_string().contains("empty"));
    parsed.open(PASSWORD).unwrap();
    parsed.check_caller(1, 0).unwrap();
    assert!(parsed.check_caller(2, 0).is_err());

    let empty_path = fixture("erc8519-pbkdf2.json").replace("m/5326/3600/1/0/0/0", "");
    let p = parse(&empty_path).unwrap();
    p.open(PASSWORD).unwrap();
    p.check_caller(1, 0).unwrap();

    let short = fixture("erc8519-pbkdf2.json").replace("m/5326/3600/1/0/0/0", "m/5326/3600/1/0/0");
    let p = parse(&short).unwrap();
    p.open(PASSWORD).unwrap();
    assert!(p.check_path().unwrap_err().to_string().contains("path"));

    let other_chain = fixture("erc8519-pbkdf2.json").replace("m/5326/3600/1/0/0/0", "m/5326/3600/2/0/0/0");
    let p = parse(&other_chain).unwrap();
    p.open(PASSWORD).unwrap();
    assert!(p.check_path().is_err());

    let leading = fixture("erc8519-pbkdf2.json").replace("m/5326/3600/1/0/0/0", "m/5326/3600/1/0/00/0");
    let p = parse(&leading).unwrap();
    p.open(PASSWORD).unwrap();
    assert!(p.check_path().is_err());
}

#[test]
fn password_file_drops_one_newline() {
    let p = keystore::password_from_file(b"solo TEST password\n").unwrap();
    assert_eq!(&*p, "solo TEST password");
    assert!(keystore::password_from_file(b"\n").is_err());
    assert!(keystore::password_from_file(b"").is_err());
}

#[test]
fn every_checksum_field_changed_is_refused() {
    let password = "testpassword🔑";
    let base = cheap(&fixture("erc8519-pbkdf2.json"), ACCOUNT, password, |_| {});
    parse(&base).unwrap().open(password).unwrap();

    let cases: &[(&str, fn(&mut serde_json::Value))] = &[
        ("iv", |v| {
            let mut iv = v["crypto"]["cipher"]["params"]["iv"].as_str().unwrap().to_string();
            iv.replace_range(30..32, "08");
            v["crypto"]["cipher"]["params"]["iv"] = serde_json::Value::String(iv);
        }),
        ("cipher", |v| {
            let mut m = v["crypto"]["cipher"]["message"].as_str().unwrap().to_string();
            m.replace_range(0..2, "00");
            v["crypto"]["cipher"]["message"] = serde_json::Value::String(m);
        }),
        ("pubkey", |v| {
            let mut m = v["pubkey"].as_str().unwrap().to_string();
            m.replace_range(0..2, "00");
            v["pubkey"] = serde_json::Value::String(m);
        }),
        ("vrf_root", |v| {
            let mut m = v["vrf_root"].as_str().unwrap().to_string();
            m.replace_range(0..2, "53");
            v["vrf_root"] = serde_json::Value::String(m);
        }),
        ("chain_id", |v| {
            v["chain_id"] = serde_json::json!(2);
            v["path"] = serde_json::json!("");
        }),
        ("role", |v| {
            v["role"] = serde_json::json!(1);
            v.as_object_mut().unwrap().remove("vrf_root");
            v["path"] = serde_json::json!("");
        }),
        ("xmss_log_lifetime", |v| {
            v["xmss_log_lifetime"] = serde_json::json!(31);
        }),
        ("vrf_log_lifetime", |v| {
            v["vrf_log_lifetime"] = serde_json::json!(31);
        }),
        ("checksum", |v| {
            let mut m = v["crypto"]["checksum"]["message"].as_str().unwrap().to_string();
            m.replace_range(0..2, "00");
            v["crypto"]["checksum"]["message"] = serde_json::Value::String(m);
        }),
    ];
    for (name, tweak) in cases {
        // Build a valid cheap keystore, then change one field and leave the checksum as it was for that valid file.
        let mut v: serde_json::Value = serde_json::from_str(&base).unwrap();
        tweak(&mut v);
        // For role 1 the form requires dropping vrf; checksum of the original covered vrf, so verification fails.
        let text = serde_json::to_string(&v).unwrap();
        let parsed = parse(&text);
        if name == &"role" {
            // builder form after dropping vrf_root: parse may succeed, open must fail checksum
            let p = parsed.expect("builder form");
            let err = p.open(password).err().unwrap().to_string();
            assert!(err.contains("password is wrong or the keystore was changed"), "{name}: {err}");
        } else {
            let p = parsed.unwrap_or_else(|e| panic!("{name} form: {e}"));
            let err = p.open(password).err().unwrap().to_string();
            assert!(err.contains("password is wrong or the keystore was changed"), "{name}: {err}");
        }
    }
}

#[test]
fn duplicate_field_is_an_error() {
    let base = fixture("erc8519-pbkdf2.json");
    let dup = base.replacen("\"version\": 5", "\"version\": 5,\n    \"version\": 5", 1);
    assert!(parse(&dup).is_err());
}

#[test]
fn unknown_fields_are_ignored() {
    let base = fixture("erc8519-pbkdf2.json");
    let extra = base.replacen("\"version\": 5", "\"extra\": 1,\n    \"version\": 5", 1);
    parse(&extra).unwrap().open(PASSWORD).unwrap();
}
