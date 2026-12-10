#!/usr/bin/env bash
# Bounded run (one copy, both CI jobs call it): run CMD under a
# wall-clock bound, tee its output to a
# temp log and to this script's stdout, and propagate its exit status. If
# CMD has not exited within BOUND_S seconds it is killed (with a loud
# BOUND HIT line naming NAME and the last line of the log matching LAST_RE,
# "(none)" if there is none) and this script exits 124. On any exit of this
# script no child process survives.
#
# Usage: bounded-run.sh NAME BOUND_S LAST_RE CMD [ARGS...]
#   NAME    job name for the BOUND HIT line (e.g. bench/an505)
#   BOUND_S wall-clock bound for the run, in seconds
#   LAST_RE grep -E pattern for the "last test started" line (e.g. '^run ');
#           the matched line's first word is stripped (the runner's prefix)
#   CMD     the command to run (e.g. cargo run --release)
set -euo pipefail

name=$1
bound=$2
last_re=$3
shift 3

log=$(mktemp)
hit=$log.hit
run=; timer=
# On any exit (incl. Ctrl-C / TERM of this script) no run or timer survives.
trap 'kill -KILL -- ${run:+-$run} ${timer:+-$timer} 2>/dev/null || true; rm -f "$log" "$hit"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Job control: each background job below is its own process group, so one
# kill reaches every process in it (cargo execs the runner, qemu-system-arm).
set -m
# The run: stdin from /dev/null so a background QEMU never touches the
# terminal (SIGTTIN/SIGTTOU would stop it).
("$@" </dev/null 2>&1 | tee "$log") &
run=$!
# Timer, not a poll: one sleep for the bound, then kill the run's group.
(sleep "$bound"; : >"$hit"; kill -KILL -- "-$run" 2>/dev/null) &
timer=$!
set +m
rc=0
wait "$run" || rc=$?   # the event: the run's process exits
kill -KILL -- "-$timer" 2>/dev/null || true
# The timer is dead by signal: reap it with stderr quieted, else bash reports
# the kill as a "Killed: 9" job notice at the next wait or exit — a reader
# takes that for a failure. The BOUND HIT path is unaffected: a notice there
# (the run's own death, waited above) sits next to the loud BOUND HIT line
# that says why the run was killed.
wait "$timer" 2>/dev/null || true
if [ -e "$hit" ]; then
  last=$(grep -E "$last_re" "$log" | tail -n 1 || true)   # none if it hung before the first such line
  last=${last#* }   # strip the runner's prefix word (e.g. "run ")
  echo "!!!! $name BOUND HIT: QEMU still running after ${bound} s, killed; last test started: ${last:-(none)}"
  exit 124
fi
exit "$rc"
