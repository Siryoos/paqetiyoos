#!/usr/bin/env bash
# Controlled experiments on the high-RTT download bottleneck (rtt=200ms, loss 0 and 1%).
export CPUS_SRV=12,13 CPUS_CLI=14,15 CPUS_TOOL=16-19 BIN=/opt/bin/paqet-new RTTS="200" LOSSES="0 1" DIRS="down" REPS=2 SIZE=${SIZE:-134217728}
run() { local label=$1; shift; env "$@" /opt/sweep.sh "$label"; }
run exp-default       X=1
run exp-win2048       SRV_SND=2048 CLI_RCV=2048
run exp-win4096       SRV_SND=4096 CLI_RCV=4096
run exp-win4096+buf   SRV_SND=4096 CLI_RCV=4096 STREAMBUF=8388608 SMUXBUF=16777216
run exp-win8192+buf   SRV_SND=8192 CLI_RCV=8192 STREAMBUF=8388608 SMUXBUF=16777216
