//! EIP-8559: the two pqkeygen files, the specification's example, each refusal, and `mark_used`.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use solo_host::protection::{self, Loaded, Taken};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pqkeygen").join(name)
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("prot-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn pubkey_of(file: &str) -> [u8; 40] {
    let text = fs::read_to_string(fixture(file)).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let hex = v["data"][0]["pubkey"].as_str().unwrap().strip_prefix("0x").unwrap();
    let mut out = [0u8; 40];
    for i in 0..40 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

const ROOT: [u8; 32] = [
    0x40, 0xb0, 0x1c, 0xe1, 0x90, 0x33, 0xd8, 0x4f, 0xab, 0x5e, 0xfe, 0x59, 0xe9, 0x17, 0xa0, 0xe1, 0x08, 0xf1, 0x11, 0x54, 0xea, 0x01,
    0xc3, 0x03, 0x03, 0x31, 0x0a, 0x59, 0xa0, 0x91, 0xcf, 0x22,
];

#[test]
fn the_two_pqkeygen_files() {
    let fresh = Loaded::read(&fixture("pqkeygen-fresh-protection.json")).unwrap();
    fresh.check_root(&ROOT).unwrap();
    let h = fresh.history(&pubkey_of("pqkeygen-fresh-protection.json"), None).unwrap();
    assert!(h.used.is_empty() && !h.did_duties() && h.highest_source.is_none());

    let registered = Loaded::read(&fixture("pqkeygen-registered-protection.json")).unwrap();
    registered.check_root(&ROOT).unwrap();
    let h = registered.history(&pubkey_of("pqkeygen-registered-protection.json"), None).unwrap();
    assert_eq!(h.used, vec![(17968, 17968)]);
    assert!(!h.did_duties(), "leaf 17968 is below 2^15 and there is no vote or block");
}

#[test]
fn the_eip_example_after_40_byte_pubkeys() {
    let example = r#"{
  "metadata": {
    "interchange_format_version": "6",
    "genesis_validators_root": "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"
  },
  "data": [
    {
      "pubkey": "0x9023e9124c4c6a0af5f47af8c4d042dcb93c2341654d727c3d8ec48199d05b040000000000000000",
      "used_leaf_ranges": [
        { "first": "0", "last": "0" },
        { "first": "32768", "last": "35776" },
        { "first": "1610645504", "last": "1611415504" }
      ],
      "signed_blocks": [
        { "slot": "96250", "signing_root": "0x4ff6f743a43f3b4f95350831aeaf0a122a1a392922c45d804280284a69eb850b" }
      ],
      "signed_attestations": [
        { "source_epoch": "3005", "target_epoch": "3006", "signing_root": "0x587d6a4f59a58fe24f406e0502413e77fe1babddee641fda30034ed37ecc884d" },
        { "source_epoch": "3007", "target_epoch": "3008" }
      ]
    },
    {
      "pubkey": "0x1d5a6e0b3c47f2e89a01b6d4c3e2f7a8b9c0d1e2f3a4b5c6d7e8f90a1b2c3d4e0000000000000000",
      "used_leaf_ranges": [ { "first": "0", "last": "0" } ],
      "signed_blocks": [],
      "signed_attestations": []
    }
  ]
}"#;
    let dir = scratch("example");
    let path = dir.join("p.json");
    fs::write(&path, example).unwrap();
    let loaded = Loaded::read(&path).unwrap();
    let mut pk = [0u8; 40];
    pk[..32].copy_from_slice(&[
        0x90, 0x23, 0xe9, 0x12, 0x4c, 0x4c, 0x6a, 0x0a, 0xf5, 0xf4, 0x7a, 0xf8, 0xc4, 0xd0, 0x42, 0xdc, 0xb9, 0x3c, 0x23, 0x41, 0x65,
        0x4d, 0x72, 0x7c, 0x3d, 0x8e, 0xc4, 0x81, 0x99, 0xd0, 0x5b, 0x04,
    ]);
    let h = loaded.history(&pk, None).unwrap();
    assert_eq!(h.used, vec![(0, 0), (32768, 35776), (1610645504, 1611415504)]);
    assert_eq!(h.highest_source, Some(3007));
    assert_eq!(h.highest_target, Some(3008));
    assert_eq!(h.highest_block_slot, Some(96250));
    assert!(h.did_duties());
    fs::remove_dir_all(&dir).unwrap();
}

fn write_and_read(tag: &str, text: &str) -> Result<Loaded, String> {
    let dir = scratch(tag);
    let path = dir.join("p.json");
    fs::write(&path, text).unwrap();
    Loaded::read(&path).map_err(|e| e.to_string())
}

#[test]
fn refusals() {
    let good = fs::read_to_string(fixture("pqkeygen-fresh-protection.json")).unwrap();
    assert!(write_and_read("ver", &good.replace("\"6\"", "\"5\"")).err().unwrap().contains("version"));
    assert!(write_and_read("root", &good.replace("0x40b0", "40b0")).err().unwrap().contains("0x"));
    assert!(write_and_read("lead", &good.replace("\"used_leaf_ranges\": []", "\"used_leaf_ranges\": [{\"first\":\"01\",\"last\":\"1\"}]"))
        .err()
        .unwrap()
        .contains("decimal"));
    assert!(write_and_read("sign", &good.replace("\"used_leaf_ranges\": []", "\"used_leaf_ranges\": [{\"first\":\"-1\",\"last\":\"1\"}]"))
        .err()
        .unwrap()
        .contains("decimal"));
    assert!(write_and_read("order", &good.replace("\"used_leaf_ranges\": []", "\"used_leaf_ranges\": [{\"first\":\"5\",\"last\":\"4\"}]"))
        .err()
        .unwrap()
        .contains("first"));
    assert!(write_and_read("dup", &good.replacen("\"interchange_format_version\": \"6\"", "\"interchange_format_version\": \"6\", \"interchange_format_version\": \"6\"", 1))
        .err()
        .unwrap()
        .contains("duplicate"));
    let loaded = Loaded::read(&fixture("pqkeygen-fresh-protection.json")).unwrap();
    assert!(loaded.check_root(&[0; 32]).is_err());
    assert!(loaded.history(&[0; 40], None).err().unwrap().to_string().contains("no item"));
}

const OURS: Taken = Taken { first: 1048576, last: 2097151, import: [7; 16] };

/// A vote, a block or a duty leaf: each alone says that the key has worked.
#[test]
fn each_trace_of_a_duty_counts_alone() {
    let dir = scratch("duty");
    let pk = pubkey_of("pqkeygen-fresh-protection.json");
    let fresh: serde_json::Value = serde_json::from_str(&fs::read_to_string(fixture("pqkeygen-fresh-protection.json")).unwrap()).unwrap();
    for (name, entry, duty) in [
        ("signed_attestations", serde_json::json!({ "source_epoch": "0", "target_epoch": "0" }), true),
        ("signed_blocks", serde_json::json!({ "slot": "0" }), true),
        ("used_leaf_ranges", serde_json::json!({ "first": "5", "last": "32768" }), true),
        ("used_leaf_ranges", serde_json::json!({ "first": "5", "last": "32767" }), false),
    ] {
        let mut v = fresh.clone();
        v["data"][0][name] = serde_json::json!([entry]);
        fs::write(dir.join("p.json"), v.to_string()).unwrap();
        let history = Loaded::read(&dir.join("p.json")).unwrap().history(&pk, None).unwrap();
        assert_eq!(history.did_duties(), duty, "{name} {entry}");
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn mark_used_twice_adds_one_range_and_keeps_order() {
    let dir = scratch("mark");
    let path = dir.join("p.json");
    let text = r#"{
  "metadata": {
    "interchange_format_version": "6",
    "genesis_validators_root": "0x40b01ce19033d84fab5efe59e917a0e108f11154ea01c30303310a59a091cf22",
    "note": "keep me"
  },
  "data": [
    {
      "pubkey": "0x3d1ec94cc3795de8326f496541fba4df6042cab57879a2b6d5a63b0c0369674d17af95ad4cea995a",
      "extra": true,
      "used_leaf_ranges": [],
      "signed_blocks": [],
      "signed_attestations": []
    }
  ]
}"#;
    fs::write(&path, text).unwrap();
    fs::set_permissions(&path, PermissionsExt::from_mode(0o640)).unwrap();
    let pk = pubkey_of("pqkeygen-fresh-protection.json");
    let loaded = Loaded::read(&path).unwrap();
    protection::mark_used(&loaded, &pk, &OURS).unwrap();
    let loaded = Loaded::read(&path).unwrap();
    protection::mark_used(&loaded, &pk, &OURS).unwrap();
    let again = Loaded::read(&path).unwrap();
    assert_eq!(again.history(&pk, None).unwrap().used, vec![(1048576, 2097151)]);
    assert!(again.history(&pk, Some(&OURS)).unwrap().used.is_empty());
    let other = Taken { import: [8; 16], ..OURS };
    assert_eq!(again.history(&pk, Some(&other)).unwrap().used.len(), 1, "another import's range is not ours");
    let written = fs::read_to_string(&path).unwrap();
    assert!(written.contains("\"note\": \"keep me\"") || written.contains("\"note\":\"keep me\""), "{written}");
    assert!(written.contains("\"extra\": true") || written.contains("\"extra\":true"), "{written}");
    let meta = written.find("metadata").unwrap();
    let data = written.find("\"data\"").unwrap();
    assert!(meta < data, "field order of the root");
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
    // through a link the file itself is changed, and the link stays
    let link = dir.join("link.json");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    protection::mark_used(&Loaded::read(&link).unwrap(), &pk, &other).unwrap();
    assert!(link.is_symlink());
    assert_eq!(Loaded::read(&path).unwrap().history(&pk, None).unwrap().used.len(), 2);
    // changed since read
    let loaded = Loaded::read(&path).unwrap();
    fs::write(&path, written.replace("keep me", "changed")).unwrap();
    assert!(protection::mark_used(&loaded, &pk, &Taken { first: 1, last: 2, ..OURS }).err().unwrap().to_string().contains("changed"));
    fs::remove_dir_all(&dir).unwrap();
}
