#!/usr/bin/env bash
# Buffer x window matrix after the ENOBUFS fix. rtt=200ms, 100 Mbit/s bottleneck, download, 10 reps.
# shellcheck source=lab/cpus.sh
. "$(dirname "$0")/cpus.sh"
export BIN=/opt/bin/paqet-new RTTS="200" LOSSES="0 1" DIRS="down" REPS=${REPS:-10} SIZE=${SIZE:-67108864} RATE_UP=100 RATE_DOWN=100 OUT=${OUT:-/results/matrix}
mkdir -p $OUT
run() { local label=$1; shift; env "$@" /opt/sweep.sh "$label"; }
for buf in 2 4 8; do
  B="STREAMBUF=$((buf*1048576)) SMUXBUF=$((buf*2097152))"
  run "buf${buf}-defwnd"   $B
  run "buf${buf}-win4096"  $B SRV_SND=4096 CLI_RCV=4096
  run "buf${buf}-auto100"  $B "EXTRA_KCP=    autownd_mbps: 100"
done
