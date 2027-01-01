//! The frame reader and the reply header. Expected values are the wire's own: `[cmd][len u16 BE][payload]`.
use solo_api::wire::{HEADER_LEN, INFO, MAX_PAYLOAD, RESET};
use solo_api::Refusal;
use solo_fw_frame_test::frame::{reply, FrameReader, Push, REPLY_LEN};

const KEY_STATUS: u8 = 2;
const NONCE: u8 = 5;

/// A reader over a buffer nothing else aliases, as the image's is a static.
fn reader() -> FrameReader<'static> {
    FrameReader::new(Box::leak(Box::new([0u8; MAX_PAYLOAD])))
}

/// Whether a push gave this whole frame (`Push` borrows the reader, so it compares field by field).
fn is_frame(push: Push<'_>, cmd: u8, payload: &[u8]) -> bool {
    matches!(push, Push::Frame(c, p) if c == cmd && p == payload)
}

/// Pushes the bytes; the frames that came out whole (index of their last byte, command, payload), where `TooLong`
/// came, and how many pushes stayed pending.
fn feed(reader: &mut FrameReader<'_>, bytes: &[u8]) -> (Vec<(usize, u8, Vec<u8>)>, Vec<usize>, usize) {
    let (mut frames, mut too_long, mut pending) = (Vec::new(), Vec::new(), 0);
    for (at, &byte) in bytes.iter().enumerate() {
        match reader.push(byte) {
            Push::Pending => pending += 1,
            Push::TooLong => too_long.push(at),
            Push::Frame(cmd, payload) => frames.push((at, cmd, payload.to_vec())),
        }
    }
    (frames, too_long, pending)
}

/// The header of a frame of `len` payload bytes.
fn head(cmd: u8, len: usize) -> [u8; HEADER_LEN] {
    [cmd, (len >> 8) as u8, len as u8]
}

#[test]
fn a_frame_in_one_piece_byte_by_byte() {
    let mut r = reader();
    assert!(!r.is_open());
    assert!(matches!(r.push(INFO), Push::Pending) && r.is_open());
    assert!(matches!(r.push(0), Push::Pending) && r.is_open());
    assert!(is_frame(r.push(0), INFO, &[]) && !r.is_open());
    // `[KEY_STATUS][0][3][7 8 9]`: the payload comes byte by byte and the frame is whole at its last byte.
    let (frames, too_long, pending) = feed(&mut r, &[KEY_STATUS, 0, 3, 7, 8, 9]);
    assert_eq!((frames, too_long, pending), (vec![(5, KEY_STATUS, vec![7, 8, 9])], vec![], 5));
    assert_eq!(r.buffer()[..3], [7, 8, 9]);
    assert!(!r.is_open());
    // A zero-length frame is whole at the third byte; the next one follows at once.
    let (frames, too_long, pending) = feed(&mut r, &[RESET, 0, 0, NONCE, 0, 0]);
    assert_eq!((frames, too_long, pending), (vec![(2, RESET, vec![]), (5, NONCE, vec![])], vec![], 4));
}

#[test]
fn two_frames_in_one_packet() {
    let mut r = reader();
    // One 64-byte packet: `INFO`, then `RESET` with a one-byte payload, then a third frame's header `[5][BB][BB]`.
    let mut packet = vec![INFO, 0, 0, RESET, 0, 1, 0xAA, 5];
    packet.extend_from_slice(&[0xBB; 64 - 8]);
    let (frames, too_long, pending) = feed(&mut r, &packet);
    // The third header names 0xBBBB bytes, past MAX_PAYLOAD: said once at its last byte, the rest of the packet ignored.
    assert_eq!((frames, too_long, pending), (vec![(2, INFO, vec![]), (6, RESET, vec![0xAA])], vec![9], 61));
    assert!(r.is_open(), "ignoring");
    assert!(matches!(r.push(0), Push::Pending) && r.is_open());
    r.silence();
    assert!(!r.is_open());
}

#[test]
fn is_open_in_each_state() {
    let mut r = reader();
    assert!(!r.is_open(), "a fresh reader");
    r.push(NONCE);
    assert!(r.is_open(), "one header byte in");
    r.push(0);
    r.push(2);
    assert!(r.is_open(), "the header whole, the payload not");
    r.push(1);
    assert!(r.is_open(), "one of two payload bytes");
    r.push(2);
    assert!(!r.is_open(), "the frame whole");
    r.push(0xFF);
    r.push(0xFF);
    assert!(matches!(r.push(0xFF), Push::TooLong) && r.is_open(), "ignoring");
    assert!(matches!(r.push(0), Push::Pending) && r.is_open(), "still ignoring");
    r.silence();
    assert!(!r.is_open(), "after silence");
    r.silence();
    assert!(!r.is_open(), "silence on an idle reader");
    r.push(INFO);
    r.wipe();
    assert!(r.is_open(), "a wipe changes nothing of the frame being read");
    r.silence();
    assert!(!r.is_open());
}

#[test]
fn the_lengths_zero_max_max_plus_one_and_65535() {
    // 0.
    let mut r = reader();
    let (frames, too_long, pending) = feed(&mut r, &head(NONCE, 0));
    assert_eq!((frames, too_long, pending), (vec![(2, NONCE, vec![])], vec![], 2));
    // MAX_PAYLOAD: whole at its last byte, the buffer holding all of it.
    let body = core::array::from_fn::<u8, MAX_PAYLOAD, _>(|i| (i % 251) as u8);
    let mut whole = head(KEY_STATUS, MAX_PAYLOAD).to_vec();
    whole.extend_from_slice(&body);
    let (frames, too_long, pending) = feed(&mut r, &whole);
    assert_eq!((frames.len(), too_long), (1, vec![]));
    assert_eq!((frames[0].0, frames[0].1, frames[0].2.len()), (HEADER_LEN + MAX_PAYLOAD - 1, KEY_STATUS, MAX_PAYLOAD));
    assert_eq!(frames[0].2, body);
    assert_eq!(pending, HEADER_LEN + MAX_PAYLOAD - 1);
    assert_eq!(r.buffer(), &body[..]);
    assert!(!r.is_open());
    // MAX_PAYLOAD + 1 and 65 535: TooLong at the third byte, then nothing until silence.
    for len in [MAX_PAYLOAD + 1, u16::MAX as usize] {
        let mut r = reader();
        let (frames, too_long, pending) = feed(&mut r, &head(KEY_STATUS, len));
        assert_eq!((frames, too_long, pending), (vec![], vec![2], 2), "len {len}");
        assert!(r.is_open());
        let (frames, too_long, pending) = feed(&mut r, &[0; 700]);
        assert_eq!((frames, too_long, pending), (vec![], vec![], 700), "len {len}: ignored, said once");
        assert_eq!(r.buffer(), &[0; MAX_PAYLOAD][..], "len {len}: nothing of it was kept");
    }
}

#[test]
fn half_a_frame_then_silence_then_a_whole_frame() {
    let mut r = reader();
    // A frame leaves its payload in the buffer.
    feed(&mut r, &[RESET, 0, 4, 0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(&r.buffer()[..4], &[0xDE, 0xAD, 0xBE, 0xEF]);
    // Half of the next one: two header bytes, then silence.
    assert!(matches!(r.push(NONCE), Push::Pending) && matches!(r.push(0), Push::Pending) && r.is_open());
    r.silence();
    assert!(!r.is_open());
    assert!(r.buffer().iter().all(|&b| b == 0), "the payload buffer reads zero");
    // The dropped half doesn't join the next frame: this one comes out whole and alone.
    let (frames, too_long, pending) = feed(&mut r, &[INFO, 0, 2, 1, 2]);
    assert_eq!((frames, too_long, pending), (vec![(4, INFO, vec![1, 2])], vec![], 4));
}

#[test]
fn too_long_ignores_even_what_looks_like_a_frame_until_silence() {
    let mut r = reader();
    assert!(matches!(r.push(0xFF), Push::Pending) && matches!(r.push(0xFF), Push::Pending));
    assert!(matches!(r.push(0xFF), Push::TooLong), "said once");
    // Bytes that look like a frame: ignored, and said nothing.
    let (frames, too_long, pending) = feed(&mut r, &[INFO, 0, 0, RESET, 0, 0]);
    assert_eq!((frames, too_long, pending), (vec![], vec![], 6));
    r.silence();
    // A real frame: the only one that comes out.
    let (frames, too_long, pending) = feed(&mut r, &[NONCE, 0, 0]);
    assert_eq!((frames, too_long, pending), (vec![(2, NONCE, vec![])], vec![], 2));
}

#[test]
fn the_reply_of_a_success_and_of_every_refusal() {
    let mut out = [0xEE; REPLY_LEN];
    // A payload of 300 bytes, as the signer leaves it in the room: `[0][0x01][0x2C][payload]`.
    out[HEADER_LEN..HEADER_LEN + 300].copy_from_slice(&[0x42; 300]);
    assert_eq!(reply(&mut out, Ok(300)), HEADER_LEN + 300);
    assert_eq!(out[..HEADER_LEN], [0, 0x01, 0x2C]);
    assert_eq!(&out[HEADER_LEN..HEADER_LEN + 300], &[0x42; 300]);
    assert_eq!(out[HEADER_LEN + 300], 0xEE, "nothing past the reply is touched");
    // The longest reply, and an empty success as `ADMIN`'s and `RESET`'s.
    assert_eq!(reply(&mut out, Ok(REPLY_LEN - HEADER_LEN)), REPLY_LEN);
    assert_eq!(out[..HEADER_LEN], [0, 0x0E, 0x01]);
    assert_eq!(reply(&mut out, Ok(0)), HEADER_LEN);
    assert_eq!(out[..HEADER_LEN], [0, 0, 0]);
    // Every refusal: its number, and an empty payload.
    let refusals = [
        (Refusal::BadFrame, 1),
        (Refusal::BadRequest, 2),
        (Refusal::UnknownKey, 3),
        (Refusal::WrongPath, 4),
        (Refusal::NoOpenEntry, 5),
        (Refusal::WrongMessage, 6),
        (Refusal::CounterTooBig, 7),
        (Refusal::BadCounter, 8),
        (Refusal::BeginAgain, 9),
        (Refusal::WrongReveal, 10),
        (Refusal::Slashable, 16),
        (Refusal::AboveCeiling, 17),
        (Refusal::BeforeFork, 18),
        (Refusal::UnknownDuty, 19),
        (Refusal::WrongNetwork, 20),
        (Refusal::LeavesUsedUp, 21),
        (Refusal::WrongFee, 22),
        (Refusal::WrongBlock, 23),
        (Refusal::NotProvisioned, 32),
        (Refusal::BoardFrozen, 33),
        (Refusal::KeyFrozen, 34),
        (Refusal::KeyInactive, 35),
        (Refusal::CounterWorn, 36),
        (Refusal::NoToken, 48),
        (Refusal::Busy, 49),
        (Refusal::CommitFailed, 64),
        (Refusal::SelfCheckFailed, 65),
        (Refusal::VaultFailed, 66),
        (Refusal::BadNonce, 80),
        (Refusal::BadAuthorization, 81),
        (Refusal::ActRefused, 82),
        (Refusal::OldOrder, 83),
    ];
    // A new refusal doesn't compile here until it is in this match: put it into the list above too.
    let listed = |refusal: Refusal| match refusal {
        Refusal::BadFrame | Refusal::BadRequest | Refusal::UnknownKey | Refusal::WrongPath | Refusal::NoOpenEntry
        | Refusal::WrongMessage | Refusal::CounterTooBig | Refusal::BadCounter | Refusal::BeginAgain | Refusal::WrongReveal
        | Refusal::Slashable | Refusal::AboveCeiling | Refusal::BeforeFork | Refusal::UnknownDuty | Refusal::WrongNetwork
        | Refusal::LeavesUsedUp | Refusal::WrongFee | Refusal::WrongBlock | Refusal::NotProvisioned | Refusal::BoardFrozen | Refusal::KeyFrozen
        | Refusal::KeyInactive | Refusal::CounterWorn | Refusal::NoToken | Refusal::Busy | Refusal::CommitFailed
        | Refusal::SelfCheckFailed | Refusal::VaultFailed | Refusal::BadNonce | Refusal::BadAuthorization | Refusal::ActRefused
        | Refusal::OldOrder => true,
    };
    for (refusal, number) in refusals {
        assert!(listed(refusal));
        out.fill(0xEE);
        assert_eq!(reply(&mut out, Err(refusal)), HEADER_LEN, "{refusal:?}");
        assert_eq!(out[..HEADER_LEN], [number, 0, 0], "{refusal:?}");
        assert_eq!(out[HEADER_LEN], 0xEE, "{refusal:?}: the payload room isn't touched");
    }
}
