#!/usr/bin/env bash
# WireGuard-over-transport comparison at the live path's RTT (93 ms measured DE1<->arvan), 100 Mbit assumed bottleneck.
# Rows per run in $OUT/wg.jsonl (label = config|loss|rep).
# shellcheck source=lab/cpus.sh
. "$(dirname "$0")/cpus.sh"
export OUT=${OUT:-/results/wg-campaign} RTT_MS=93 JITTER_MS=1 RATE_UP=100 RATE_DOWN=100
mkdir -p $OUT; REPS=${REPS:-3}
for loss in 0 1; do for rep in $(seq 1 $REPS); do
  L="loss=$loss|rep=$rep"
  LOSS=$loss /opt/wg.sh direct "direct-wg|$L"
  LOSS=$loss KCP_PROD=1 BIN=/opt/bin/paqet-prod /opt/wg.sh run "prod-bin-prod-cfg|$L"
  LOSS=$loss KCP_PROD=1 BIN=/opt/bin/paqet-new  /opt/wg.sh run "new-bin-prod-cfg|$L"
  LOSS=$loss BIN=/opt/bin/paqet-new /opt/wg.sh run "new-bin-new-defaults|$L"
  LOSS=$loss KCP_PROD=1 PACE_MBPS=90 BIN=/opt/bin/paqet-new /opt/wg.sh run "new-bin-prod-cfg-pace90|$L"
done; done
