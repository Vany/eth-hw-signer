#!/bin/sh
# Every test that needs no board: five sets side by side, a line each. With names (./test.sh host map): only those. The full output is in target/test-logs.
cd "$(dirname "$0")" || exit 1
export CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
L=$PWD/target/test-logs; rm -rf "$L"; mkdir -p "$L"
# On a new computer this installs the Rust of rust-toolchain.toml, once, before the five start together.
cargo --version || exit 1
one() {
    n=$1; shift
    CARGO_TARGET_DIR=$PWD/target/$n cargo test --release --locked "$@" > "$L/$n.log" 2>&1; rc=$?
    echo "$n: exit $rc, $(awk '/^test result/ {p += $4; f += $6} END {print p + 0 " passed, " f + 0 " failed"}' "$L/$n.log")"
    # $$ names this run: a set still going from an interrupted run can't pass for one of ours
    [ $rc = 0 ] && grep -q '^test result: ok\. [1-9]' "$L/$n.log" && touch "$L/$n.$$.ok"
}
run() {
    case $1 in
    parts) one parts --manifest-path parts/Cargo.toml ;;
    signer-test-image) one signer-test-image --manifest-path parts/Cargo.toml -p solo-signer --features test-image ;;
    host) one host --manifest-path solo/Cargo.toml ;;
    frame) one frame --manifest-path solo/fw/frame-test/Cargo.toml ;;
    map) one map --manifest-path parts/chip/map-test/Cargo.toml ;;
    *) echo "no such set: $1" ;;
    esac
}
[ $# -gt 0 ] || set -- parts signer-test-image host frame map
for s in "$@"; do run "$s" & done
wait
bad=0
for s in "$@"; do [ -e "$L/$s.$$.ok" ] || { echo "FAILED: $s, see $L"; bad=1; }; done
exit $bad
