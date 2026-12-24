#!/usr/bin/env bash
# 20 ms download regression: base vs new vs new-with-old-windows, 10 reps, interleaved cells.
# shellcheck source=lab/cpus.sh
. "$(dirname "$0")/cpus.sh"
export RTTS="20" LOSSES="0" DIRS="down" REPS=${REPS:-10} SIZE=${SIZE:-100663296} RATE_UP=100 RATE_DOWN=100 OUT=${OUT:-/results/reg20}
mkdir -p $OUT
run() { local label=$1; shift; env "$@" /opt/sweep.sh "$label"; }
run base-default   BIN=/opt/bin/paqet-base
run new-default    BIN=/opt/bin/paqet-new
run new-oldwnd     BIN=/opt/bin/paqet-new CLI_RCV=512 CLI_SND=128
run new-nojitter   BIN=/opt/bin/paqet-new JITTER_MS=0
run base-nojitter  BIN=/opt/bin/paqet-base JITTER_MS=0
run new-oldwnd-nojit BIN=/opt/bin/paqet-new CLI_RCV=512 CLI_SND=128 JITTER_MS=0
