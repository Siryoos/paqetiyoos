#!/usr/bin/env bash
# Window target vs bottleneck: does a target above the link rate cause shaper drops / retransmits, and what does it cost?
# rtt=200, download, 10 reps; bottleneck 40 and 100 Mbit; streambuf 4 MiB / smuxbuf 8 MiB; loss 0.
export CPUS_SRV=12,13 CPUS_CLI=14,15 CPUS_TOOL=16-19 BIN=/opt/bin/paqet-new RTTS="200" LOSSES="0" DIRS="down" REPS=${REPS:-10} SIZE=${SIZE:-67108864} OUT=${OUT:-/results/overshoot}
mkdir -p $OUT
run() { local label=$1; shift; env "$@" /opt/sweep.sh "$label"; }
B="STREAMBUF=4194304 SMUXBUF=8388608"
for rate in 40 100; do
  for tgt in 25 50 100 200; do
    run "link${rate}-auto${tgt}" RATE_UP=$rate RATE_DOWN=$rate $B "EXTRA_KCP=    autownd_mbps: $tgt"
  done
  run "link${rate}-static4096" RATE_UP=$rate RATE_DOWN=$rate $B SRV_SND=4096 CLI_RCV=4096
  run "link${rate}-default" RATE_UP=$rate RATE_DOWN=$rate
done
