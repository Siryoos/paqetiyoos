#!/usr/bin/env bash
# Sender pacing (network.pace_mbps) vs unpaced no-CC: goodput, retransmits, shaper drops. rtt=200, download, 6 reps.
# shellcheck source=lab/cpus.sh
. "$(dirname "$0")/cpus.sh"
export BIN=/opt/bin/paqet-new RTTS="200" LOSSES="0 1" DIRS="down" REPS=${REPS:-6} SIZE=${SIZE:-50331648} OUT=${OUT:-/results/pace}
mkdir -p $OUT
run() { local label=$1; shift; env "$@" /opt/sweep.sh "$label"; }
B="STREAMBUF=4194304 SMUXBUF=8388608"
A="EXTRA_KCP=    autownd_mbps: 200"
for rate in 40 100; do
  R="RATE_UP=$rate RATE_DOWN=$rate"
  run "link${rate}-nopace-auto200"  $R $B "$A"
  for pct in 100 95 85 70; do
    run "link${rate}-pace${pct}-auto200" $R $B "$A" PACE_MBPS=$((rate*pct/100))
  done
  run "link${rate}-pace95-default"  $R PACE_MBPS=$((rate*95/100))
  run "link${rate}-nopace-default"  $R
done
