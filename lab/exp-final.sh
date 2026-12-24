#!/usr/bin/env bash
# Candidate shipped defaults vs base, full RTT x loss x direction grid on a 100 Mbit link, 6 reps each, 32 MiB, 1 stream.
# Candidates differ only in config; same binary. Usage: exp-final.sh  (CAND_TARGET = autownd target in Mbit/s)
# shellcheck source=lab/cpus.sh
. "$(dirname "$0")/cpus.sh"
export RTTS="20 100 200 300" LOSSES="0 1" DIRS="down up" REPS=${REPS:-6} SIZE=${SIZE:-33554432} RATE_UP=100 RATE_DOWN=100 OUT=${OUT:-/results/final}
T=${CAND_TARGET:-50}
mkdir -p $OUT
run() { local label=$1; shift; env "$@" /opt/sweep.sh "$label"; }
run base                BIN=/opt/bin/paqet-base
run cur-new             BIN=/opt/bin/paqet-new
run c1-rcv768           BIN=/opt/bin/paqet-new CLI_RCV=768
run c2-auto${T}         BIN=/opt/bin/paqet-new CLI_RCV=512 CLI_SND=512 STREAMBUF=4194304 SMUXBUF=8388608 "EXTRA_KCP=    autownd_mbps: $T"
run c3-auto${T}-snd1024 BIN=/opt/bin/paqet-new CLI_RCV=512 CLI_SND=1024 STREAMBUF=4194304 SMUXBUF=8388608 "EXTRA_KCP=    autownd_mbps: $T"
