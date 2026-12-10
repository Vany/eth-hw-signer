#!/usr/bin/env bash
# bench/an505 CI job: cross-build the M0 bench for
# thumbv8m.main-none-eabihf and run it under QEMU mps2-an505 (semihosting).
# Exit status is the bench's: 0 iff M0 PASS; non-zero, with a loud BOUND HIT
# line naming the last report line, if QEMU has not exited within
# QEMU_BOUND_S (QEMU is then killed). The bounded-run mechanism is the
# shared bounded-run.sh next to this directory — no copy.
# Without the cross toolchain it prints a loud SKIP and exits 0, so CI
# goes on; the SKIP banner is the signal that this job did not run.
set -euo pipefail
cd "$(dirname "$0")"
missing=()
command -v qemu-system-arm >/dev/null || missing+=(qemu-system-arm)
command -v arm-none-eabi-gcc >/dev/null || missing+=(arm-none-eabi-gcc)
[ -d "$(rustc --print sysroot)/lib/rustlib/thumbv8m.main-none-eabihf" ] \
  || missing+=("rust target thumbv8m.main-none-eabihf")
if [ ${#missing[@]} -ne 0 ]; then
  echo "####################################################################"
  echo "## SKIP bench/an505 (Cortex-M33 / QEMU M0 bench): NOT RUN, missing:"
  printf '##   %s\n' "${missing[@]}"
  echo "####################################################################"
  # The skip is machine-visible: this job's LAST line is exactly this
  # marker, so a caller reading the tail (root ci.sh) can detect and
  # re-emit it at the end of the whole log.
  echo "bench/an505 SKIPPED"
  # Required mode: a skip is then a failure, not a pass with a note.
  if [ "${BENCH_AN505_REQUIRED:-0}" = 1 ]; then
    echo "bench/an505: BENCH_AN505_REQUIRED=1, but the toolchain above is missing" >&2
    exit 1
  fi
  exit 0
fi

# Wall-clock bound on the QEMU run (the run only: a cold build, blst
# included, is slow but not a hang, so the build below is unbounded). The
# bench does few BLS ops (9 vectors x 3 ops + 4 hash checks + 1 refusal;
# a green run is well under a second of QEMU time), so 60 s is a generous
# bound.
QEMU_BOUND_S=60

cargo build --release
# '^M0 ' matches the bench's report lines; the whole report is printed after
# the ops, so a hang mid-ops shows "(none)" — the log is empty then.
exec ../bounded-run.sh bench/an505 "$QEMU_BOUND_S" '^M0 ' cargo run --release
