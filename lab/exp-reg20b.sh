#!/usr/bin/env bash
# Which client window causes the 20 ms download regression? 10 reps each, rtt=20, 100 Mbit/s, 0% loss.
export CPUS_SRV=12,13 CPUS_CLI=14,15 CPUS_TOOL=16-19 BIN=/opt/bin/paqet-new RTTS="20" LOSSES="0" DIRS="down" REPS=${REPS:-10} SIZE=${SIZE:-100663296} RATE_UP=100 RATE_DOWN=100 OUT=${OUT:-/results/reg20b}
mkdir -p $OUT
run() { local label=$1; shift; env "$@" /opt/sweep.sh "$label"; }
run rcv1024-snd512   CLI_RCV=1024 CLI_SND=512
run rcv512-snd512    CLI_RCV=512  CLI_SND=512
run rcv1024-snd128   CLI_RCV=1024 CLI_SND=128
run rcv512-snd128    CLI_RCV=512  CLI_SND=128
run rcv768-snd512    CLI_RCV=768  CLI_SND=512
