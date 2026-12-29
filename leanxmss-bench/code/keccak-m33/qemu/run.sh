#!/usr/bin/env bash
# The Cortex-M33 run of keccak-m33 under QEMU, then its control: the same image with one expected bit wrong must
# fail. Exit 0 only if the run passes and the control fails. Each QEMU run is bounded (perl's alarm: macOS has no
# timeout); a run takes a few seconds, the bound is 120 s.
set -uo pipefail
cd "$(dirname "$0")"
target=thumbv8m.main-none-eabihf
elf=target/$target/release/keccak-m33-qemu
build() {
  cargo build --release --locked --target $target "$@"
}
qemu() {
  perl -e 'alarm 120; exec @ARGV or die "$ARGV[0]: $!\n"' qemu-system-arm -machine mps2-an505 -cpu cortex-m33 -nographic \
    -semihosting-config enable=on,target=native -kernel $elf </dev/null
}
build || exit 1
qemu
run=$?
build --features wrong-bit || exit 1
qemu | tail -n 2
control=${PIPESTATUS[0]}
# Leave the image without the control's feature behind.
build || exit 1
echo "run exit=$run (want 0), control exit=$control (want 1)"
[ "$run" = 0 ] && [ "$control" = 1 ]
