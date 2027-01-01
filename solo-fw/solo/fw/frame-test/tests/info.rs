//! The text of `INFO`. The expected text is written out here line by line, not printed by the code.
use solo_api::seams::{BoardState, Freeze};
use solo_api::wire::MAX_REPLY;
use solo_fw_frame_test::info::{self, Values};

fn info_text(v: &Values<'_>) -> Option<String> {
    let mut out = [0u8; MAX_REPLY];
    let len = info::text(&mut out, v)?;
    assert!(out[len..].iter().all(|&b| b == 0), "nothing written past the text");
    Some(String::from_utf8(out[..len].to_vec()).unwrap())
}

#[test]
fn the_states_and_freezes_have_their_wire_names() {
    assert_eq!(info::board_state(BoardState::AwaitProvisioning), "await");
    assert_eq!(info::board_state(BoardState::Ready), "ready");
    assert_eq!(info::board_state(BoardState::Frozen(Freeze::Damage)), "frozen");
    assert_eq!(info::board_state(BoardState::Factory), "factory");
    assert_eq!((info::freeze(BoardState::Ready), info::freeze(BoardState::Factory)), ("-", "-"));
    let names = [Freeze::CounterLost, Freeze::OldStore, Freeze::StoreMissing, Freeze::Heads, Freeze::Damage, Freeze::CounterFault, Freeze::Level]
        .map(|f| info::freeze(BoardState::Frozen(f)));
    assert_eq!(names, ["CounterLost", "OldStore", "StoreMissing", "Heads", "Damage", "CounterFault", "Level"]);
}

#[test]
fn the_lines_in_their_order_and_wording() {
    let keys = [0u8, 1, 19];
    let text = info_text(&Values {
        board_id: &[0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        board_state: "ready",
        freeze: "-",
        counter: 7,
        last_order: 1767093600,
        keys: &keys,
        stuck_segments: 5,
        cuts: 3,
        wait_ms: 4000,
        uptime_ms: 123456,
        serial: "0123456789ab",
        build: "ea6b00f7b-dirty",
        rdp: 1,
        faults: &[],
    })
    .unwrap();
    let expected = "\
board_id=000123456789abcdefff00000000000000000000000000000000000000000000
board_state=ready
freeze=-
counter=7
last_order=1767093600
keys=0,1,19
stuck_segments=5
cuts=3
wait_ms=4000
uptime_ms=123456
serial=0123456789ab
build=ea6b00f7b-dirty
image=solo-test
rdp=1
missing=protection: anyone with this board can read the test key, never load a real one
missing=lock (this image never raises the readout protection)
missing=signed update and downgrade refusal
missing=admin signature (every admin command is accepted)
missing=sealed import
missing=key generation on the board
missing=handover and receipts
missing=device certificate
missing=rebuilding a lost part of the public tree
";
    assert_eq!(text, expected);
}

#[test]
fn a_frozen_board_at_boot_prints_its_faults_last() {
    let faults = ["region", "backup", "clock"];
    let text = info_text(&Values {
        board_id: &[0; 32],
        board_state: "frozen",
        freeze: "-",
        counter: 0,
        last_order: 0,
        keys: &[],
        stuck_segments: 0,
        cuts: 0,
        wait_ms: 0,
        uptime_ms: 0,
        serial: "000000000000",
        build: "ea6b00f7b",
        rdp: 0,
        faults: &faults,
    })
    .unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(&lines[..14], &[
        "board_id=0000000000000000000000000000000000000000000000000000000000000000",
        "board_state=frozen",
        "freeze=-",
        "counter=0",
        "last_order=0",
        "keys=",
        "stuck_segments=0",
        "cuts=0",
        "wait_ms=0",
        "uptime_ms=0",
        "serial=000000000000",
        "build=ea6b00f7b",
        "image=solo-test",
        "rdp=0",
    ]);
    assert_eq!(&lines[lines.len() - 3..], &["fault=region", "fault=backup", "fault=clock"]);
    assert_eq!(lines.len(), 14 + info::MISSING.len() + 3);
}

#[test]
fn the_longest_info_fits_a_reply() {
    let keys: Vec<u8> = (0..solo_api::K_MAX as u8).collect();
    let faults = ["region", "backup", "clock"];
    let longest = Values {
        board_id: &[0xff; 32],
        board_state: "frozen",
        freeze: "StoreMissing",
        counter: u32::MAX,
        last_order: u64::MAX,
        keys: &keys,
        stuck_segments: u8::MAX,
        cuts: u32::MAX,
        wait_ms: u64::MAX,
        uptime_ms: u64::MAX,
        serial: "ffffffffffff",
        build: "0123456789abcdef-dirty",
        rdp: u8::MAX,
        faults: &faults,
    };
    let mut out = [0u8; MAX_REPLY];
    let len = info::text(&mut out, &longest).expect("the longest INFO fits MAX_REPLY");
    // 815 without the two new lines; `cuts=` + 10 digits + nl = 16; `wait_ms=` + 20 digits + nl = 29;
    // `last_order=` + 20 digits + nl = 32; without `missing=proof of possession and occasional leaves`.
    assert_eq!(len, 842, "the longest text: 64 hex digits, every number at its maximum, three faults");
    let text = String::from_utf8(out[..len].to_vec()).unwrap();
    assert!(text.lines().all(|line| line.contains('=') && !line.contains('\r')));
    assert_eq!(text.lines().filter(|l| l.starts_with("missing=")).count(), 9);
    // What doesn't fit is refused as a whole, never cut off: the writes stop where the room ends.
    let mut tiny = [0u8; 11];
    assert_eq!(info::text(&mut tiny, &longest), None);
    assert_eq!(&tiny, b"board_id=ff");
}
