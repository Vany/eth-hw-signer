//! The `solo-host` command itself: an argument it doesn't know stops it before it opens the port. `import`'s cases
//! need a key of b = 21 and stand in tree.rs, which builds one.
mod common;

use common::{said, scratch, stops_before_the_board};
use solo_host::testkey;

#[test]
fn an_unknown_argument_stops_before_the_board() {
    let dir = scratch("command");
    testkey::keygen(&dir, "command", 10, 0..=4095).unwrap();
    let key = format!("--key 0 --dir {}", dir.display());
    let text = said(&format!("envelope {key}"));
    assert!(text.contains("sign a block first"), "without a block that is said before a missing board: {text}");
    std::fs::write(dir.join(solo_host::duty::LAST_BLOCK), [0u8; 112]).unwrap();
    let provision = "provision --board-id-from-serial --slot-ms 12000 --slots-per-epoch 32 --version 01000000";
    for (good, wrong) in [
        ("info".to_string(), "--key"),
        ("status --key 0".into(), "--dir"),
        (provision.into(), "--epoch"),
        (format!("attest {key} --source 1 --target 3"), "--rot"),
        (format!("block {key} --slot 5"), "--rot"),
        (format!("prefs {key} --slot 5"), "--root"),
        (format!("prefs {key} --slot 5 --fee {}", "ab".repeat(20)), "--root"),
        (format!("prefs {key} --slot 5 --fee {}", "ab".repeat(20)), "--fe"),
        (format!("ptc {key} --slot 5"), "--rot"),
        (format!("envelope {key}"), "--slot"),
        (format!("envelope {key} --fee {}", "ab".repeat(20)), "--slot"),
        ("extend --key 0 --epoch 9".into(), "--ceiling"),
        (format!("set-fee --key 0 --fee {}", "ab".repeat(20)), "--address"),
        ("keys".into(), "--key"),
        ("recover --key 0 --c-max 5".into(), "--epoch"),
        (format!("recover --key 0 --c-max 5 --fee {}", "ab".repeat(20)), "--address"),
        (format!("release --dir {}", dir.display()), "--hsh"),
        (format!("release --hash {}", "ab".repeat(32)), "--slot"),
        ("raise --key 0 --epoch 5".into(), "--c-max"),
        ("wipe".into(), "--key"),
        ("reset".into(), "--key"),
        (format!("cheat {key}"), "--slot"),
    ] {
        stops_before_the_board(&good, wrong);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
