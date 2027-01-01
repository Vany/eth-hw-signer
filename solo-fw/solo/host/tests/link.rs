//! The client's framing and its resynchronization, on the fake board.
mod common;

use std::io::ErrorKind;

use common::*;
use solo_api::records::{LeafRange, Marks};
use solo_api::wire;
use solo_api::wire::{Fee, KeyStatus};
use solo_api::{PublicKey, Refusal, SIG_LEN};
use solo_host::link::{self, Client, Error};

fn client(board: &Shared) -> Client<FakePort> {
    Client::new(FakePort::new(board.clone())).expect("the fake answers INFO")
}

fn status_frame() -> Vec<u8> {
    let status = KeyStatus {
        next_leaf: 7,
        open: Some(3),
        tokens: 35,
        anomalies: 0,
        cap_refusals: 0,
        phase: 0,
        board: 1,
        marks: Marks::default(),
        pubkey: PublicKey { p: [1; 20], root: [2; 20] },
        b: 10,
        range: LeafRange { lo: 7, hi: 1 << 20 },
        ceiling: 9,
        s_in: 5,
        fee: Some(Fee { address: [3; 20], at: 6 }),
        occasional: [0; 4],
        occasional_len: 0,
    };
    let mut buf = [0u8; 178];
    let mut w = solo_api::wire::Writer::new(&mut buf);
    status.write(&mut w).expect("fits");
    let n = w.len;
    frame(0, &buf[..n])
}
/// Every refusal number round-trips, and no other byte is one.
#[test]
fn refusal_numbers_give_the_declared_variants_back() {
    let declared = [
        1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 16, 17, 18, 19, 20, 21, 22, 23, 32, 33, 34, 35, 36, 48, 49, 64, 65, 66, 80, 81, 82, 83,
    ];
    let found: Vec<u8> = (0..=255).filter(|&n| link::refusal(n).is_some()).collect();
    assert_eq!(found, declared);
    for n in declared {
        assert_eq!(link::refusal(n).map(|r| r as u8), Some(n));
    }
    assert_eq!(link::refusal(0), None);
}

/// A reply cut in the middle (the port then gone), a length above the maximum and an unknown status: each is an
/// error that leaves the client stale.
#[test]
fn cut_long_and_unknown_replies_make_the_client_stale() {
    let cut = board(&info_text());
    lock(&cut).scripted(wire::INFO, 1, Answer::Gone(vec![0, 0, 10, 1, 2, 3, 4]));
    let mut c = client(&cut);
    assert!(matches!(c.call(wire::INFO, &[]), Err(Error::Port(e)) if e.kind() == ErrorKind::NotConnected));
    assert!(matches!(c.call(wire::INFO, &[]), Err(Error::Stale)));

    let long = board(&info_text());
    lock(&long).scripted(wire::NONCE, 0, Answer::Raw(vec![0, 0xff, 0xff]));
    let mut c = client(&long);
    assert!(matches!(c.call(wire::NONCE, &[]), Err(Error::BadReply)));
    assert!(matches!(c.call(wire::NONCE, &[]), Err(Error::Stale)));

    let unknown = board(&info_text());
    lock(&unknown).scripted(wire::RESET, 0, Answer::Raw(vec![55, 0, 0]));
    let mut c = client(&unknown);
    assert!(matches!(c.call(wire::RESET, &[]), Err(Error::BadReply)));
    assert!(matches!(c.call(wire::RESET, &[]), Err(Error::Stale)));
}

/// A reply that comes after the timeout: the client is stale, and a new client's resync drops it.
#[test]
fn a_late_reply_is_left_to_the_resync() {
    let b = board(&info_text());
    let mut c = client(&b);
    lock(&b).scripted(wire::KEY_STATUS, 0, Answer::Raw(status_frame()));
    lock(&b).hold = true;
    assert!(matches!(c.call(wire::KEY_STATUS, &[0]), Err(Error::Timeout)));
    assert!(matches!(c.call(wire::KEY_STATUS, &[0]), Err(Error::Stale)));
    {
        let mut g = lock(&b);
        g.hold = false;
        let board = &mut *g;
        board.queue.extend(std::mem::take(&mut board.held));
    }
    let mut fresh = client(&b);
    assert_eq!(lock(&b).queue.len(), 0);
    // The fresh client gets its own answer, the fake's refusal for a key it doesn't hold, not the stale success frame.
    assert!(matches!(fresh.call(wire::KEY_STATUS, &[0]), Err(Error::Refused(Refusal::UnknownKey))));

    lock(&b).scripted(wire::KEY_STATUS, 2, Answer::Raw(status_frame()));
    lock(&b).hold = true;
    assert!(matches!(fresh.call(wire::KEY_STATUS, &[0]), Err(Error::Timeout)));
    assert!(matches!(fresh.call(wire::KEY_STATUS, &[0]), Err(Error::Stale)));
    {
        let mut g = lock(&b);
        g.hold = false;
        let board = &mut *g;
        board.queue.extend(std::mem::take(&mut board.held));
    }
    fresh.resync().expect("the same client resynchronizes");
    assert_eq!(lock(&b).queue.len(), 0);
    assert!(matches!(fresh.call(wire::KEY_STATUS, &[0]), Err(Error::Refused(Refusal::UnknownKey))));
}

fn refusal_of(r: Result<Vec<u8>, Error>) -> Option<Refusal> {
    match r {
        Err(Error::Refused(r)) => Some(r),
        _ => None,
    }
}

/// A refusal is a whole exchange: the client goes on. A success reply of another form is `BadReply`.
#[test]
fn refusals_keep_the_client_and_malformed_success_does_not() {
    let b = board(&info_text());
    lock(&b).scripted(wire::KEY_STATUS, 0, Answer::Refuse(Refusal::Slashable));
    lock(&b).scripted(wire::KEY_STATUS, 1, Answer::Raw(status_frame()));
    let mut c = client(&b);
    assert_eq!(refusal_of(c.call(wire::KEY_STATUS, &[0])), Some(Refusal::Slashable));
    assert_eq!(c.call(wire::KEY_STATUS, &[0]).unwrap().len(), 178);
    assert_eq!(refusal_of(c.call(10, &[])), Some(Refusal::BadRequest), "a command the board doesn't know");

    for (cmd, reply) in [(wire::NONCE, frame(0, &[0; 31])), (wire::ADMIN, frame(0, &[1])), (wire::FINISH, frame(0, &[1; 1 + SIG_LEN + 5]))] {
        let b = board(&info_text());
        lock(&b).scripted(cmd, 0, Answer::Raw(reply));
        let mut c = client(&b);
        assert!(matches!(c.call(cmd, &[]), Err(Error::BadReply)), "cmd {cmd}");
    }
}

/// `wait_for_port` needs the port to vanish and come back, each within the bound.
#[test]
fn waiting_for_the_port_needs_vanish_and_return() {
    let path = std::env::temp_dir().join(format!("solo-host-link-{}.tty", std::process::id()));
    std::fs::write(&path, b"").unwrap();
    let error = link::wait_for_port(path.to_str().unwrap(), std::time::Duration::from_millis(300)).unwrap_err();
    assert!(error.to_string().contains("vanish"), "{error}");
    let other = path.clone();
    std::thread::spawn(move || {
        std::fs::remove_file(&other).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        std::fs::write(&other, b"").unwrap();
    });
    link::wait_for_port(path.to_str().unwrap(), std::time::Duration::from_secs(5)).unwrap();
    std::fs::remove_file(&path).unwrap();
}
