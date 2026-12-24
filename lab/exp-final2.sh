#!/usr/bin/env bash
# Defaults decision grid after the DE1-equivalent finding (client sndwnd 512 caps upload at high RTT).
# shellcheck source=lab/cpus.sh
. "$(dirname "$0")/cpus.sh"
export RTTS="20 100 200 300" LOSSES="0 1" DIRS="down up" REPS=${REPS:-4} SIZE=${SIZE:-33554432} RATE_UP=100 RATE_DOWN=100 OUT=${OUT:-/results/final2}
mkdir -p $OUT
run() { local label=$1; shift; env "$@" /opt/sweep.sh "$label"; }
run base            BIN=/opt/bin/paqet-base
run cur-new         BIN=/opt/bin/paqet-new
run c4-snd1024-rcv768 BIN=/opt/bin/paqet-new CLI_SND=1024 CLI_RCV=768
run c5-snd2048-rcv768 BIN=/opt/bin/paqet-new CLI_SND=2048 CLI_RCV=768
