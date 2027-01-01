//! The fee recipient on the host (§7.1): the address on the command line; `set-fee`'s sequence and bytes on the fake
//! board, parsed back; a preference's address, given or the board's; what stops before the port or before any `BEGIN`.
//! `import --fee`'s bytes stand in tree.rs, which builds the b = 21 tree they need.
mod common;

use std::path::PathBuf;

use common::*;
use solo_api::wire::{Act, Admin, Fee, ADMIN, BEGIN, KEY_STATUS, NONCE};
use solo_host::link::Client;
use solo_host::{admin, duty, sign, testkey};

const ADDRESS: [u8; 20] = [0xab; 20];
/// The fake's key starts with this one.
const BOARDS: [u8; 20] = [0x11; 20];

fn client(b: &Shared) -> Client<FakePort> {
    Client::new(FakePort::new(b.clone())).expect("the fake answers INFO")
}

fn setup(tag: &str) -> (PathBuf, Shared, testkey::Tree) {
    let dir = scratch(tag);
    testkey::keygen(&dir, tag, 10, 0..=4095).unwrap();
    let b = board(&info_text());
    keyed(&b, &dir);
    let tree = testkey::Tree::open(&dir).unwrap();
    (dir, b, tree)
}

/// The counts of `KEY_STATUS`, `NONCE`, `ADMIN` and `BEGIN` the fake saw.
fn counts(b: &Shared) -> [usize; 4] {
    let all = lock(b).counts;
    [all[KEY_STATUS as usize], all[NONCE as usize], all[ADMIN as usize], all[BEGIN as usize]]
}

/// The last `ADMIN` payload the fake took.
fn last_admin(b: &Shared) -> Vec<u8> {
    lock(b).last_admin.clone().expect("an ADMIN was sent")
}

/// 40 hex digits, `0x` allowed before them and either case the same; 39 digits, 41 and a `g` are errors that repeat
/// the word. An address prints as `0x` and 40 lower-case digits.
#[test]
fn a_fee_recipient_on_the_command_line() {
    let digits = "ab".repeat(20);
    for word in [digits.clone(), format!("0x{digits}"), format!("0x{}", digits.to_uppercase()), "Ab".repeat(20)] {
        assert_eq!(admin::fee_address(&word).unwrap(), ADDRESS, "{word}");
    }
    // 39 digits, 41, a `g` for the last digit.
    for bad in [digits[..39].to_string(), format!("{digits}0"), format!("{}g", &digits[..39]), "0x".to_string(), String::new()] {
        let err = admin::fee_address(&bad).unwrap_err().to_string();
        assert!(err.contains(&bad) && err.contains("isn't a fee recipient: 40 hex digits"), "{bad}: {err}");
    }
    assert_eq!(admin::address_text(&ADDRESS), format!("0x{digits}"));
}

/// `set-fee`: `KEY_STATUS` for `s_in`, `NONCE`, the act with the address, `KEY_STATUS` again. The board shows the
/// address afterwards, with the order's own time, and the fake's key holds it.
#[test]
fn set_fee_sends_the_act_and_reads_the_address_back() {
    let (_dir, b, tree) = setup("set-fee");
    let mut c = client(&b);
    let fee = admin::set_fee(&mut c, 0, ADDRESS).unwrap();
    assert_eq!(fee.address, ADDRESS);
    let payload = last_admin(&b);
    let sent = Admin::read(&payload).unwrap();
    assert_eq!(sent.act, Act::SetFee { key: 0, s_in: 5, address: ADDRESS });
    assert!(sent.signed_at > 1_600_000_000, "the computer's clock");
    assert_eq!(sent.nonce, [0x42; 32]);
    assert_eq!(counts(&b), [2, 1, 1, 0]);
    assert_eq!(sign::key_status(&mut c, &tree, 0).unwrap().fee, Some(fee));
    assert_eq!(duty::preferences_body(7, &[3; 32], &ADDRESS)[48..68], ADDRESS);
}

/// A board that shows another address after the act, or none: an error that names both, and nothing more was sent.
#[test]
fn a_board_that_shows_another_address_after_set_fee_is_an_error() {
    for (tag, fee, none) in [("set-fee-kept", Some(Fee { address: BOARDS, at: 5 }), false), ("set-fee-none", None, true)] {
        let (_dir, b, _tree) = setup(tag);
        let mut g = lock(&b);
        let key = g.keyed.as_mut().unwrap();
        (key.fee, key.keep_fee) = (fee, true);
        drop(g);
        let err = admin::set_fee(&mut client(&b), 0, ADDRESS).unwrap_err().to_string();
        let shown = if none { "no fee recipient".to_string() } else { format!("fee recipient {}", admin::address_text(&BOARDS)) };
        assert!(err.contains(&format!("the board shows {shown} after the act, not {} sent", admin::address_text(&ADDRESS))), "{err}");
        assert_eq!(counts(&b), [2, 1, 1, 0]);
    }
}

/// A preference pays the address given, though the board has another, and nothing is asked for it; without one, the
/// board's; with none on the board, an error that names `set-fee`, and no `BEGIN` was sent. The body the board keeps
/// carries the address at its bytes 48..68.
#[test]
fn a_preference_pays_the_given_or_the_boards_address() {
    let (_dir, b, tree) = setup("prefs-fee");
    let mut c = client(&b);
    assert_eq!(duty::prefs_address(&mut c, &tree, 0, Some(ADDRESS)).unwrap(), ADDRESS);
    assert_eq!(counts(&b), [0, 0, 0, 0], "nothing asked");
    assert_eq!(duty::prefs_address(&mut c, &tree, 0, None).unwrap(), BOARDS);
    lock(&b).keyed.as_mut().unwrap().fee = None;
    // The given one goes even so: this is how a person sees the refusal.
    assert_eq!(duty::prefs_address(&mut c, &tree, 0, Some(ADDRESS)).unwrap(), ADDRESS);
    let err = duty::prefs_address(&mut c, &tree, 0, None).unwrap_err().to_string();
    assert!(err.contains("key 0 has no fee recipient") && err.contains("set-fee --key 0 --fee ADDRESS"), "{err}");
    assert_eq!(counts(&b), [2, 0, 0, 0], "no BEGIN");
    // Signed with the given address: the fake's `BEGIN` carried it, as its kept copy of the body shows.
    let body = duty::preferences_body(9, &duty::slot_root(2, 9), &ADDRESS).to_vec();
    let signed = sign::sign(&mut c, &tree, 0, 2, &body).unwrap();
    assert!(lean_xmss::verify(&lean_xmss::LeanXmssPublicKey::from_bytes(&testkey::pubkey_bytes(tree.pubkey())), &signed.m, &lean_xmss::LeanXmssSignature::from_bytes(&signed.signature)));
    let cache = lock(&b).keyed.as_ref().unwrap().cache.clone();
    assert_eq!(cache.len(), 1);
    assert_eq!((cache[0].0, cache[0].1[48..68].try_into().unwrap(), signed.e), (2, ADDRESS, 0));
    assert_eq!(counts(&b), [3, 0, 0, 1]);
}

/// A bad address stops each of the three commands before the port is opened: 39 digits, 41, a `g`.
#[test]
fn a_bad_address_stops_before_the_port() {
    let dir = scratch("fee-command");
    testkey::keygen(&dir, "fee-command", 10, 0..=4095).unwrap();
    let key = format!("--key 0 --dir {}", dir.display());
    let digits = "ab".repeat(20);
    for bad in [format!("0x{}", &digits[..39]), format!("{digits}0"), format!("{}g", &digits[..39])] {
        for command in [
            format!("import {key} --ceiling 9 --range 1 --fee {bad}"),
            format!("set-fee --key 0 --fee {bad}"),
            format!("prefs {key} --slot 5 --fee {bad}"),
            format!("envelope {key} --fee {bad}"),
        ] {
            let text = said(&command);
            assert!(text.contains(&format!("{bad} isn't a fee recipient: 40 hex digits")), "{command}: {text}");
            assert!(!text.contains("/nonexistent/port"), "{command} reached the port: {text}");
        }
    }
    // Without `--fee`, `set-fee` names it; `import` and `prefs` take it or leave it.
    let text = said("set-fee --key 0");
    assert!(text.contains("--fee is needed, with no default") && !text.contains("/nonexistent/port"), "{text}");
    std::fs::remove_dir_all(&dir).unwrap();
}
