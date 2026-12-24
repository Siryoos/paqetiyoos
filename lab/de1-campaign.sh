#!/usr/bin/env bash
# DE1-equivalent campaign (runs on the Homelab host). de1-srv cgroup: 2 CPUs / 2 GiB + competing 0.4 CPU / 400 MB burner.
# Variants: prod binary + prod-parity config; new binary + prod-parity config; new binary + new defaults.
set -u
D=$(dirname "$0"); OUT=${OUT:-$HOME/paqet-lab-results/de1}; export OUT; mkdir -p "$OUT"; REPS=${REPS:-3}
PROD="SRV_SND=2048 SRV_RCV=2048 CLI_SND=2048 CLI_RCV=2048 MTU=1400"
run_variant() { # name bin envstring rtt
  local name=$1 bin=$2 envs=$3 rtt=$4
  env $envs BIN=$bin RTT_MS=$rtt JITTER_MS=1 $D/de1.sh up || { echo "{\"label\":\"$name rtt=$rtt\",\"error\":\"start failed\"}" >> $OUT/de1-results.jsonl; return; }
  for rep in $(seq 1 $REPS); do
    for dir in down up; do
      env $envs BIN=$bin $D/de1.sh measure "$name|rtt=$rtt|$dir|x4|rep=$rep" -dir $dir -conns 4 -size 33554432 2>&1 | tail -1 >/dev/null
    done
  done
  # one traced run per variant for syscall profile
  env $envs BIN=$bin STRACE=25 $D/de1.sh measure "$name|rtt=$rtt|down|x4|strace" -dir down -conns 4 -size 33554432 >/dev/null 2>&1
  docker exec de1-srv cat /tmp/strace.out > $OUT/strace-$name-rtt$rtt.txt 2>/dev/null || true
}
for rtt in 20 93; do
  [ -z "${SKIP_PROD:-}" ] && run_variant prod-bin-prod-cfg /opt/bin/paqet-prod "$PROD" $rtt
  [ -n "${ONLY_PROD:-}" ] || run_variant new-bin-prod-cfg  /opt/bin/paqet-new  "$PROD" $rtt
  [ -n "${ONLY_PROD:-}" ] || run_variant new-bin-new-defaults /opt/bin/paqet-new "X=1" $rtt
done
$D/de1.sh down
echo done > $OUT/DONE
