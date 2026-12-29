//! The wire format over an in-process board.
#[allow(dead_code)]
mod common;

use common::*;
use lean_core::proto::*;
use lean_core::*;

/// A board over the RAM store.
#[derive(Default)]
struct Board {
    ram: Ram,
    erase: Option<(u32, u16)>,
    millis: u32,
    /// How many more lines `info` writes after its two.
    more_lines: usize,
}

impl Platform for Board {
    fn cycles(&self) -> u32 {
        self.ram.cycles()
    }

    fn commit(&mut self, record: &[u8; RECORD_LEN]) -> Option<[u8; RECORD_LEN]> {
        self.ram.commit(record)
    }
}

impl Device for Board {
    fn info(&mut self, next_leaf: u32, out: &mut dyn core::fmt::Write) {
        writeln!(out, "next_leaf={next_leaf}").unwrap();
        writeln!(out, "serial=TEST").unwrap();
        for _ in 0..self.more_lines {
            writeln!(out, "pin=PA0").unwrap();
        }
    }

    fn erase(&mut self) -> Option<(u32, u16)> {
        self.erase
    }

    fn millis(&self) -> u32 {
        self.millis
    }
}

/// `handle` on one request: the status and the payload, after checking the frame's head against `Handled`.
fn request(signer: &mut Signer, board: &mut Board, command: u8, payload: &[u8]) -> (u8, Vec<u8>) {
    let mut reply = [0xEE; HEADER_LEN + REPLY_MAX];
    let handled = handle(signer, board, command, payload, &mut reply);
    let length = usize::from(u16::from_be_bytes([reply[1], reply[2]]));
    assert_eq!(handled.len, HEADER_LEN + length);
    assert!(handled.reset == (command == RESET && reply[0] == 0));
    (reply[0], reply[HEADER_LEN..handled.len].to_vec())
}

/// A `BEGIN` request payload.
fn begin_request(v: &Vector) -> Vec<u8> {
    let mut payload = v.e.to_be_bytes().to_vec();
    payload.extend_from_slice(&v.m);
    payload.extend_from_slice(&leaf_hash(v));
    payload.extend_from_slice(v.path.as_flattened());
    payload
}

/// A `FINISH` request payload.
fn finish_request(v: &Vector, c: u32) -> Vec<u8> {
    let mut payload = v.e.to_be_bytes().to_vec();
    payload.extend_from_slice(&v.m);
    payload.extend_from_slice(&c.to_be_bytes()[1..]);
    payload
}

fn u32s(payload: &[u8]) -> Vec<u32> {
    payload
        .chunks_exact(4)
        .map(|bytes| u32::from_be_bytes(bytes.try_into().unwrap()))
        .collect()
}

#[test]
fn a_frame_encodes_and_reads_back() {
    let mut out = [0xEE; 8];
    assert_eq!(encode(INFO, b"abc", &mut out), Some(6));
    assert_eq!(&out[..6], &[INFO, 0, 3, b'a', b'b', b'c']);
    assert_eq!(out[6..], [0xEE; 2]);
    assert_eq!(encode(INFO, b"abcd", &mut [0; 6]), None);
    let mut reader = FrameReader::<3>::new();
    assert!(!reader.is_open());
    for byte in [INFO, 0, 3, b'a', b'b'] {
        assert_eq!(reader.push(byte), Ok(None));
        assert!(reader.is_open());
    }
    assert_eq!(reader.push(b'c'), Ok(Some((INFO, &b"abc"[..]))));
    assert!(!reader.is_open());
    // A frame with no payload (INFO, ERASE, RESET) completes on its third byte, and the next frame is whole.
    let mut wire = vec![0xEE; 2 * HEADER_LEN];
    assert_eq!(encode(RESET, &[], &mut wire), Some(HEADER_LEN));
    assert_eq!(encode(ERASE, &[], &mut wire[HEADER_LEN..]), Some(HEADER_LEN));
    for byte in &wire[..HEADER_LEN - 1] {
        assert_eq!(reader.push(*byte), Ok(None));
        assert!(reader.is_open());
    }
    assert_eq!(reader.push(wire[HEADER_LEN - 1]), Ok(Some((RESET, &[][..]))));
    assert!(!reader.is_open());
    for byte in &wire[HEADER_LEN..2 * HEADER_LEN - 1] {
        assert_eq!(reader.push(*byte), Ok(None));
        assert!(reader.is_open());
    }
    assert_eq!(reader.push(wire[2 * HEADER_LEN - 1]), Ok(Some((ERASE, &[][..]))));
    assert!(!reader.is_open());
}

#[test]
fn a_frame_too_long_or_cleared_is_dropped() {
    let mut reader = FrameReader::<2>::new();
    for byte in [7, 0] {
        assert_eq!(reader.push(byte), Ok(None));
    }
    assert_eq!(reader.push(3), Err(Refusal::BadFrame));
    assert!(!reader.is_open());
    // It works again.
    for byte in [7, 0, 1] {
        assert_eq!(reader.push(byte), Ok(None));
    }
    assert_eq!(reader.push(9), Ok(Some((7, &b"\x09"[..]))));
    // A cleared partial frame is gone: the next bytes are a new head, here one that is too long.
    assert_eq!(reader.push(7), Ok(None));
    reader.clear();
    assert!(!reader.is_open());
    assert_eq!(reader.push(0), Ok(None));
    assert_eq!(reader.push(1), Ok(None));
    assert_eq!(reader.push(9), Err(Refusal::BadFrame));
}

#[test]
fn handle_answers_each_command() {
    let v = &vectors()[0];
    let mut signer = Signer::new();
    let mut board = Board {
        erase: Some((123_456, 32)),
        millis: 777,
        ..Default::default()
    };

    let (status, payload) = request(&mut signer, &mut board, INFO, &[]);
    assert_eq!((status, String::from_utf8(payload).unwrap()), (0, "next_leaf=1048576\nserial=TEST\n".to_string()));

    board.erase = None;
    assert_eq!(request(&mut signer, &mut board, ERASE, &[]), (Refusal::EraseFailed as u8, vec![]));
    board.erase = Some((123_456, 32));
    assert_eq!(request(&mut signer, &mut board, ERASE, &[]), (0, vec![0, 1, 0xE2, 0x40, 0, 32]));

    // A `BEGIN` of the wrong length is a bad frame; of a wrong path, a refusal with nothing in it.
    assert_eq!(request(&mut signer, &mut board, BEGIN, &begin_request(v)[1..]), (Refusal::BadFrame as u8, vec![]));
    let mut wrong = begin_request(v);
    wrong[700] ^= 1;
    assert_eq!(request(&mut signer, &mut board, BEGIN, &wrong), (Refusal::WrongPath as u8, vec![]));
    assert!(board.ram.store.is_empty());

    let (status, payload) = request(&mut signer, &mut board, BEGIN, &begin_request(v));
    assert_eq!(status, 0);
    assert_eq!(payload.len(), 44);
    let r0: Node = payload[..20].try_into().unwrap();
    let counts = u32s(&payload[20..]);
    assert_eq!(counts.len(), 6);
    assert_eq!(counts[1..4], [1, 2, 3].map(|k| counts[0] + k), "the phases in order");
    assert_eq!(counts[4], counts[..4].iter().sum::<u32>());
    assert_eq!(counts[5], 777);
    assert_eq!(board.ram.commits, 2);

    let c = least_c(v.e, &v.m, &r0);
    let mut other = finish_request(v, c);
    other[10] ^= 1;
    assert_eq!(request(&mut signer, &mut board, FINISH, &other), (Refusal::WrongMessage as u8, vec![]));
    let bad = not_a_codeword(v, &r0, c);
    assert_eq!(request(&mut signer, &mut board, FINISH, &finish_request(v, bad)), (Refusal::NotCodeword as u8, vec![]));
    assert_eq!(request(&mut signer, &mut board, FINISH, &finish_request(v, c)[..46]), (Refusal::BadFrame as u8, vec![]));

    let (status, payload) = request(&mut signer, &mut board, FINISH, &finish_request(v, c));
    assert_eq!(status, 0);
    assert_eq!(payload.len(), REPLY_MAX);
    assert_eq!(&payload[..SIG_LEN], &v.sig[..]);
    let counts = u32s(&payload[SIG_LEN..]);
    assert_eq!(counts.len(), 7);
    assert_eq!(counts[1..6], [1, 2, 3, 4, 5].map(|k| counts[0] + k), "the phases in order");
    assert_eq!(counts[6], counts[..6].iter().sum::<u32>());
    assert_eq!(board.ram.commits, 3);
    // A second finish finds no entry.
    assert_eq!(request(&mut signer, &mut board, FINISH, &finish_request(v, c)), (Refusal::NoOpenEntry as u8, vec![]));

    // `RESET`: an empty reply, then the board restarts; with a payload it is a bad frame and no restart.
    let mut reply = [0xEE; HEADER_LEN + REPLY_MAX];
    assert!(handle(&mut signer, &mut board, RESET, &[], &mut reply).reset);
    assert_eq!(&reply[..HEADER_LEN], &[0, 0, 0]);
    assert!(!handle(&mut signer, &mut board, RESET, &[0], &mut reply).reset);

    // Unknown commands, and a payload where none belongs.
    for (command, payload) in [(0, vec![]), (6, vec![]), (INFO, vec![0]), (ERASE, vec![0])] {
        assert_eq!(request(&mut signer, &mut board, command, &payload), (Refusal::BadFrame as u8, vec![]));
    }
}

#[test]
fn info_text_is_cut_to_the_reply() {
    let mut signer = Signer::new();
    let mut board = Board {
        more_lines: 1000,
        ..Default::default()
    };
    let (status, payload) = request(&mut signer, &mut board, INFO, &[]);
    assert_eq!(status, 0);
    assert_eq!(payload.len(), REPLY_MAX);
    assert!(payload.starts_with(b"next_leaf=1048576\nserial=TEST\n"));
}

#[test]
fn a_request_reads_byte_by_byte_like_on_the_board() {
    // The host's frame goes through the reader a byte at a time, then to `handle`.
    let v = &vectors()[0];
    let mut signer = Signer::new();
    let mut board = Board::default();
    let mut reader = FrameReader::<REQUEST_MAX>::new();
    let mut frame = vec![0xEE; HEADER_LEN + REQUEST_MAX];
    assert_eq!(encode(BEGIN, &begin_request(v), &mut frame), Some(HEADER_LEN + REQUEST_MAX));
    let mut command = None;
    for (k, &byte) in frame.iter().enumerate() {
        assert_eq!(reader.is_open(), k > 0);
        if let Some((head, payload)) = reader.push(byte).unwrap() {
            assert_eq!(payload.len(), REQUEST_MAX);
            command = Some(head);
        }
    }
    assert!(!reader.is_open());
    assert_eq!(command, Some(BEGIN));
    // A reply holds a whole `FINISH` reply, and `encode` makes a frame of exactly it.
    let (status, payload) = request(&mut signer, &mut board, BEGIN, &frame[HEADER_LEN..]);
    assert_eq!(status, 0);
    let r0: Node = payload[..20].try_into().unwrap();
    let c = least_c(v.e, &v.m, &r0);
    let (status, payload) = request(&mut signer, &mut board, FINISH, &finish_request(v, c));
    assert_eq!(status, 0);
    assert_eq!(&payload[..SIG_LEN], &v.sig[..]);
    let mut wire = vec![0xEE; HEADER_LEN + REPLY_MAX];
    assert_eq!(encode(0, &payload, &mut wire), Some(HEADER_LEN + REPLY_MAX));
    let mut head = vec![0xEE; HEADER_LEN];
    head[0] = 0;
    head[1..].copy_from_slice(&(REPLY_MAX as u16).to_be_bytes());
    assert_eq!(&wire[..HEADER_LEN], &head[..]);
}
