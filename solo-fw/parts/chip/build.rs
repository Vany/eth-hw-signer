//! Put memory.x on the linker search path (cortex-m-rt's link.x includes it)
//! and stamp the image with the git revision it was built from.
use std::{env, fs, path::PathBuf, process::Command};

/// The one line `git` prints, or `None`.
fn git_line(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string()).filter(|s| !s.is_empty())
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

    println!("cargo:rustc-env=BUILD_GIT_SHA={}", git_line(&["rev-parse", "--short", "HEAD"]).unwrap_or_else(|| "unknown".into()));
    // A new commit with no file change must still move `build=`: HEAD is only a `ref:` line,
    // so the refs directory is watched too.
    let git_dir = git_line(&["rev-parse", "--git-dir"]);
    let common_dir = git_line(&["rev-parse", "--git-common-dir"]);
    if let Some(dir) = git_dir {
        println!("cargo:rerun-if-changed={}", PathBuf::from(dir).join("HEAD").display());
    }
    if let Some(dir) = common_dir {
        let refs = PathBuf::from(dir).join("refs");
        println!("cargo:rerun-if-changed={}", refs.display());
    }
}
