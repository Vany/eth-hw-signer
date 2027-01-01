//! `provision` and `wipe` on the fake board: the encoded acts carry the one test admin hash; `provision`'s header
//! has the board's id before provisioning, all zero. `extend` takes `s_in` from `KEY_STATUS`.
mod common;

use common::*;
use solo_api::records::ForkEntry;
use solo_api::wire::{Act, Admin};
use solo_host::admin;
use solo_host::link::Client;
use solo_host::testkey;

fn client(b: &Shared) -> Client<FakePort> {
    Client::new(FakePort::new(b.clone())).expect("the fake answers INFO")
}

fn last_admin(b: &Shared) -> Vec<u8> {
    lock(b).last_admin.clone().expect("an ADMIN was sent")
}

#[test]
fn provision_and_wipe_carry_the_test_admin_hash() {
    let b = board(&info_text());
    let mut c = client(&b);
    let mut hash = [0u8; 32];
    keccak256::shake256(&[b"solo TEST admin"], &mut hash);
    assert_eq!(admin::admin_hash(), hash);
    let genesis = ForkEntry { epoch: 0, version: [9, 0, 0, 1], slot_ms: 12_000, slots_per_epoch: 32, pq: true };
    let id = admin::provision(&mut c, genesis).unwrap();
    let mut from_serial = [0u8; 32];
    keccak256::shake256(&[b"0123456789ABCDEF01234567"], &mut from_serial);
    assert_eq!(id, from_serial, "the board id is SHAKE256 of the serial INFO prints");
    let bytes = last_admin(&b);
    let provision = Admin::read(&bytes).expect("it parses");
    assert_eq!(provision.board_id, [0u8; 32], "the header's id is what INFO prints: all zero before provisioning");
    assert_eq!(provision.act, Act::Provision { board_id: id, admin_hash: hash, genesis });
    assert!(provision.authorization.is_empty() && provision.signed_at > 1_600_000_000, "no authorization, the computer's clock");
    assert_eq!(provision.nonce, [0x42; 32]);

    admin::send(&mut c, &admin::wipe_act()).unwrap();
    assert_eq!(Admin::read(&last_admin(&b)).unwrap().act, Act::Wipe { next_admin: hash }, "after a wipe the board takes only the admin that was named");
    assert!(admin::extend_act(solo_api::K_MAX as u8, 60, 99).is_none());
    assert_eq!(admin::board_id(&info_text()).unwrap(), [0u8; 32]);
}

/// `extend`: `KEY_STATUS` for `s_in`, then the act with that `s_in`.
#[test]
fn extend_sends_the_s_in_key_status_gave() {
    let dir = scratch("extend");
    testkey::keygen(&dir, "extend", 10, 0..=4095).unwrap();
    let b = board(&info_text());
    keyed(&b, &dir);
    let mut c = client(&b);
    admin::extend(&mut c, 2, 99).unwrap();
    assert_eq!(Admin::read(&last_admin(&b)).unwrap().act, Act::Extend { entries: core::array::from_fn(|k| (k == 2).then_some(solo_api::wire::Extension { s_in: 5, epoch: 99 })) }, "the s_in is KEY_STATUS'");
    std::fs::remove_dir_all(dir).unwrap();
}
