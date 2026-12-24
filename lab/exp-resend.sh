#!/usr/bin/env bash
# Spurious-retransmit investigation: fast-resend threshold x reordering (jitter) x loss x link rate. rtt=200, download.
# "fast" mode equivalent via manual: nodelay 0, interval 30, nocongestion 1, wdelay true; only `resend` varies.
# shellcheck source=lab/cpus.sh
. "$(dirname "$0")/cpus.sh"
export BIN=/opt/bin/paqet-new RTTS="200" DIRS="down" REPS=${REPS:-4} SIZE=${SIZE:-50331648} OUT=${OUT:-/results/resend}
mkdir -p $OUT
run() { local label=$1; shift; env "$@" /opt/sweep.sh "$label"; }
for rate in 40 100; do for jit in 0 10; do for loss in 0 1; do for rs in 0 2 4 8; do
  K=$'    nodelay: 0\n    interval: 30\n    resend: '$rs$'\n    nocongestion: 1\n    wdelay: true\n    autownd_mbps: 100'
  run "rate${rate}-jit${jit}-resend${rs}" LOSSES=$loss JITTER_MS=$jit RATE_UP=$rate RATE_DOWN=$rate KCP_MODE=manual STREAMBUF=4194304 SMUXBUF=8388608 "EXTRA_KCP=$K"
done; done; done; done
