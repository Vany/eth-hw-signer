//! Put memory.x on the linker search path (cortex-m-rt's link.x includes it)
//! and stamp the image with the git revision it was built from: `-dirty`
//! while git reports a change in a tree the image is built from.
use std::{env, fs, path::PathBuf, process::Command};

/// The trees this image is built from: a change git reports in one makes the stamp dirty.
const TREES: [&str; 4] = ["../../solo/fw", "../../parts", "../../bsp-u585", "../../hal"];
/// What rebuilds the stamp: the trees above, the image's own by its sources and build files alone, since a build itself writes
/// into `solo/fw/target` and a watched whole tree would rerun this script on every build.
const WATCHED: [&str; 7] =
    ["src", "Cargo.toml", "Cargo.lock", ".cargo/config.toml", "../../parts", "../../bsp-u585", "../../hal"];

/// What `git` prints, or `None` if it fails.
fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The one line `git` prints, or `None`.
fn git_line(args: &[&str]) -> Option<String> {
    git(args).filter(|s| !s.is_empty())
}

fn main() {
    let out = match env::var_os("OUT_DIR") {
        Some(dir) => PathBuf::from(dir),
        // cargo always sets OUT_DIR for a build script.
        None => panic!("OUT_DIR is not set"),
    };
    fs::copy("memory.x", out.join("memory.x")).unwrap_or_else(|e| panic!("memory.x: {e}"));
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rerun-if-changed=memory.x");

    let mut revision = git_line(&["rev-parse", "--short", "HEAD"]).unwrap_or_else(|| "unknown".into());
    // `git status` prints a line per change, a file not yet known to git included. No answer is no clean stamp.
    let mut status = ["status", "--porcelain", "--"].to_vec();
    status.extend(TREES);
    if git(&status).map_or(true, |changes| !changes.is_empty()) {
        revision.push_str("-dirty");
    }
    println!("cargo:rustc-env=BUILD_GIT_SHA={revision}");
    // A new commit with no file change must still move `build=`: HEAD is only a `ref:` line,
    // so the refs directory is watched too.
    let git_dir = git_line(&["rev-parse", "--git-dir"]);
    let common_dir = git_line(&["rev-parse", "--git-common-dir"]);
    if let Some(dir) = git_dir {
        println!("cargo:rerun-if-changed={}", PathBuf::from(dir).join("HEAD").display());
    }
    if let Some(dir) = common_dir {
        println!("cargo:rerun-if-changed={}", PathBuf::from(dir).join("refs").display());
    }
    // A changed source never keeps a clean stamp.
    for tree in WATCHED {
        println!("cargo:rerun-if-changed={tree}");
    }
}
