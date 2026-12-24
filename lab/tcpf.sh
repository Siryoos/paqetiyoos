#!/usr/bin/env bash
# Verifies the per-stream TCP-flags resend question. Client asks the server to use flags "SA" (default PA).
# Phases: steady state, then server process restart (loses its per-client flag map), then session recovery.
# Prints server->client packet counts per 2s bucket: how many used the requested flags vs default.
set -uo pipefail
# shellcheck source=lab/cpus.sh
. "$(dirname "$0")/cpus.sh"
export CLI_RF=SA RTT_MS=20 LOSS=0 JITTER_MS=0 OUT=/tmp
BIN=${BIN:?} /opt/lab.sh up >/dev/null
ip netns exec srv tcpdump -l -nn -i s0 'tcp src port 9999' 2>/dev/null | awk '{f=$0; sub(/.*Flags \[/,"",f); sub(/\].*/,"",f); print systime(), f; fflush()}' > /tmp/flags.txt &
TD=$!
ip netns exec cli /opt/bin/labtool fetch -dir down -size 524288 -conns 2 -repeat 0 -dur 36s > /tmp/tcpf-fetch.json &
sleep 12
echo "t=12s: restarting server process"
pkill -f "[p]aqet-(base|new|rc) run -c /run/lab/srv.yaml"; sleep 1
ip netns exec srv taskset -c $CPUS_SRV $BIN run -c /run/lab/srv.yaml >/run/lab/srv2.log 2>&1 &
wait %2 2>/dev/null
sleep 1; kill $TD 2>/dev/null
python3 - <<'PY'
import collections
b=collections.defaultdict(collections.Counter); t0=None
for l in open('/tmp/flags.txt'):
    p=l.split(None,1)
    if len(p)<2: continue
    t=int(p[0]); t0=t0 or t
    b[(t-t0)//2*2][p[1].strip()]+=1
for k in sorted(b): print(f"t={k:3d}s", dict(b[k]))
PY
cat /tmp/tcpf-fetch.json
/opt/lab.sh down
