#!/usr/bin/env bash
# Old/new client-server interoperability on the real pcap path. Master 625b549 = "base", this branch = "new".
# Each combination transfers 32 MiB up and down with sha256 verification (labtool) over rtt=50ms, 0.5% loss.
# Every row is a JSON line in $OUT/interop.jsonl: ok/fail counts plus goodput.
# shellcheck source=lab/cpus.sh
. "$(dirname "$0")/cpus.sh"
export RTT_MS=50 LOSS=0.5 JITTER_MS=2 OUT=${OUT:-/results/interop}
mkdir -p $OUT
B=/opt/bin/paqet-base; N=/opt/bin/paqet-new
combo() { # label cli_bin srv_bin [env...]
  local label=$1 cb=$2 sb=$3; shift 3
  env "$@" CLI_BIN=$cb SRV_BIN=$sb /opt/lab.sh up >$OUT/up-$label.log 2>&1 || { echo "{\"label\":\"$label\",\"up\":\"failed\"}" >> $OUT/interop.jsonl; /opt/lab.sh down; return; }
  for dir in up down; do
    env "$@" CLI_BIN=$cb SRV_BIN=$sb timeout 120 /opt/lab.sh measure "$label|$dir" -dir $dir -size 33554432 -conns 4 -repeat 1 >/dev/null 2>&1 || echo "{\"label\":\"$label|$dir\",\"timeout\":true}" >> $OUT/interop.jsonl
  done
  /opt/lab.sh down
}
combo base-cli__base-srv   $B $B
combo base-cli__new-srv    $B $N
combo new-cli__base-srv    $N $B
combo new-cli__new-srv     $N $N
combo new-cli-ack__new-srv $N $N CONNECT_ACK=1
combo base-cli__new-srv-ackcfg $B $N CONNECT_ACK=1
combo new-cli-ack__base-srv $N $B CONNECT_ACK=1
