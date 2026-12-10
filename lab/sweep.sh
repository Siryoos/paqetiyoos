#!/usr/bin/env bash
# sweep.sh <label> : grid over RTT x loss x direction x reps for the configuration in the environment.
# Results: $OUT/results.jsonl (one JSON per run, tagged with label|rtt|loss|dir|rep).
set -uo pipefail
LABEL=${1:?label}; : "${RTTS:=20 100 200 300}" "${LOSSES:=0 1}" "${REPS:=3}" "${SIZE:=33554432}" "${CONNS_T:=1}" "${DIRS:=up down}"
export OUT=${OUT:-/results}
for rtt in $RTTS; do for loss in $LOSSES; do
  RTT_MS=$rtt LOSS=$loss JITTER_MS=${JITTER_MS:-$(( rtt / 20 ))} /opt/lab.sh up >/dev/null || { echo "up failed $rtt $loss"; continue; }
  for dir in $DIRS; do for rep in $(seq 1 $REPS); do
    RTT_MS=$rtt LOSS=$loss /opt/lab.sh measure "$LABEL|rtt=$rtt|loss=$loss|$dir|rep=$rep" -dir $dir -size $SIZE -conns $CONNS_T -repeat 1 >/dev/null
  done; done
done; done
/opt/lab.sh down
echo "sweep $LABEL done" >> $OUT/progress.log
