//! Boot decision table. Pure, so that host tests can include it by `#[path]`.

#![allow(dead_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootAction {
    Run,
    PersistThenDfu,
    Dfu,
}

/// 24-row decision from `{valid} × {go_dfu 0,1,2} × {iwdg_rst} × {persisted}`.
pub fn boot_action(valid: bool, go_dfu: u32, iwdg_rst: bool, persisted: bool) -> BootAction {
    if !valid {
        return BootAction::Run;
    }
    let gf = match go_dfu {
        0 | 1 | 2 => go_dfu,
        _ => 1,
    };
    let want_dfu = gf != 0 || iwdg_rst;
    if !want_dfu {
        return BootAction::Run;
    }
    let need_persist = !persisted && (gf == 1 || iwdg_rst);
    if need_persist {
        BootAction::PersistThenDfu
    } else {
        BootAction::Dfu
    }
}