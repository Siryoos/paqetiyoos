#!/usr/bin/env bash
# Window sizing x KCP congestion control, rtt=200ms, download. Two bottlenecks: 100 and 40 Mbit/s.
# shellcheck source=lab/cpus.sh
. "$(dirname "$0")/cpus.sh"
export BIN=/opt/bin/paqet-new RTTS="200" LOSSES="0 1" DIRS="down" REPS=2 SIZE=${SIZE:-100663296}
NC0=$'    nodelay: 0\n    interval: 30\n    resend: 2\n    nocongestion: 0\n    wdelay: true'
NC1=$'    nodelay: 0\n    interval: 30\n    resend: 2\n    nocongestion: 1\n    wdelay: true'
run() { local label=$1; shift; env "$@" /opt/sweep.sh "$label"; }
for rate in 100 40; do
  R="RATE_UP=$rate RATE_DOWN=$rate"
  run "r$rate-default"        $R X=1
  run "r$rate-win4096"        $R SRV_SND=4096 CLI_RCV=4096
  run "r$rate-win4096-nc0"    $R SRV_SND=4096 CLI_RCV=4096 KCP_MODE=manual "EXTRA_KCP=$NC0"
  run "r$rate-default-nc0"    $R KCP_MODE=manual "EXTRA_KCP=$NC0"
  run "r$rate-auto100"        $R "EXTRA_KCP=    autownd_mbps: 100"
  run "r$rate-auto100-nc0"    $R KCP_MODE=manual "EXTRA_KCP=$NC0
    autownd_mbps: 100"
done
