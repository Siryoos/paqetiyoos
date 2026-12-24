#!/usr/bin/env bash
# Candidate tweaks for the WG-over-forward path, all on the production KCP config, new binary unless stated. CPU/RSS recorded.
# shellcheck source=lab/cpus.sh
. "$(dirname "$0")/cpus.sh"
export OUT=${OUT:-/results/wg-campaign2} RTT_MS=93 JITTER_MS=1 RATE_UP=100 RATE_DOWN=100
mkdir -p $OUT; REPS=${REPS:-3}
for loss in 0 1; do for rep in $(seq 1 $REPS); do
  L="loss=$loss|rep=$rep"
  LOSS=$loss KCP_PROD=1 BIN=/opt/bin/paqet-prod /opt/wg.sh run "prod-bin-prod-cfg|$L"
  LOSS=$loss KCP_PROD=1 BIN=/opt/bin/paqet-new  /opt/wg.sh run "new-bin-prod-cfg|$L"
  LOSS=$loss KCP_PROD=1 STREAMBUF=4194304 SMUXBUF=8388608 BIN=/opt/bin/paqet-new /opt/wg.sh run "new-prod-cfg-buf4|$L"
  LOSS=$loss KCP_PROD=1 REPLAY_GUARD=1 BIN=/opt/bin/paqet-new /opt/wg.sh run "new-prod-cfg-guard|$L"
  LOSS=$loss KCP_PROD=1 BLOCK=aes-128-gcm BIN=/opt/bin/paqet-new /opt/wg.sh run "new-prod-cfg-gcm|$L"
done; done
