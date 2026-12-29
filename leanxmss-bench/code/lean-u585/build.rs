//! Put memory.x on the linker search path (cortex-m-rt's link.x includes it)
//! and bake in what the image was built from: the git id of the `code`
//! directory's contents. INFO prints it, the host refuses a board whose id is
//! not the one it was told to expect. It is the id of a tree, not of a commit,
//! so the same sources give the same id in any repository.
use std::{env, fs, path::PathBuf, process::Command};

fn git(args: &[&str]) -> String {
    let out = Command::new("git").args(args).output().expect("git");
    assert!(out.status.success(), "git {args:?} failed: the image could not say which code it is");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::copy("memory.x", out.join("memory.x")).unwrap();
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rerun-if-changed=memory.x");

    // The closing slash matters: without it git reads the two dots as a range and gives the commit.
    let tree = git(&["rev-parse", "--verify", "HEAD:./../"]);
    // A change not committed shows in the id, and the host refuses such a board.
    let dirty = if git(&["status", "--porcelain", "--", ".."]).is_empty() { "" } else { "-dirty" };
    // A path that never exists: this runs on every build, so the id is never an older build's.
    println!("cargo:rerun-if-changed=always");
    println!("cargo:rustc-env=BUILD_ID={}{dirty}", &tree[..12]);
}
