#!/usr/bin/env bash
# fec.sh: FEC (dshard/pshard) vs none, 4-stream download, lossy 93 ms path. Runs in the lab container (netns).
# Records goodput, retransmits, CPU/Gbit via lab.sh measure. FEC is applied to BOTH ends (it is wire-incompatible).
set -uo pipefail
export OUT=${OUT:-/results} BIN=/opt/bin/paqet-x RTT_MS=93 JITTER_MS=1 RATE_UP=100 RATE_DOWN=100 CLI_SND=1024 CLI_RCV=1024 SRV_SND=1024 SRV_RCV=1024 BLOCK=aes-128-gcm LOG=warn
: > $OUT/fec.jsonl
for loss in 0.2 1 3; do
  for cfg in "none:" "10-3:10 3" "10-1:10 1" "5-2:5 2"; do
    name=${cfg%%:*}; sh=${cfg#*:}; D=""; P=""; [ -n "$sh" ] && { D=${sh% *}; P=${sh#* }; }
    for rep in 1 2 3; do
      DSHARD=$D PSHARD=$P LOSS=$loss /opt/lab.sh up >/dev/null 2>&1 || { echo "up failed $name $loss"; continue; }
      /opt/lab.sh measure "fec-$name-loss$loss-r$rep" -dir down -size 134217728 -conns 4 -repeat 1 >> $OUT/fec.raw 2>&1
      /opt/lab.sh down
    done
  done
done
cp $OUT/results.jsonl $OUT/fec.jsonl 2>/dev/null
