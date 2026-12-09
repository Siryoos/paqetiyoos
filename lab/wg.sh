#!/usr/bin/env bash
# WireGuard over the paqet UDP forward, mirroring the live DE1 <-> arvan layout, inside the lab namespaces:
#   cli ns: wgc 10.200.0.2/30 (peer endpoint 127.0.0.1:51922 = paqet client UDP forward, mtu 1280)
#   srv ns: wgs 10.200.0.1/30 (listen 51820); the paqet server dials UDP 127.0.0.1:51820 in the srv ns
# usage (env): BIN/CLI_BIN/SRV_BIN, KCP_PROD, RTT_MS, LOSS, JITTER_MS, RATE_UP/RATE_DOWN, WG_MTU (default 1280)
#   wg.sh run <label> : brings everything up, measures, tears down; one JSON line per measurement in $OUT/wg.jsonl
#   wg.sh direct <label> : same measurements with WG endpoint straight over the shaped link (no paqet; UDP in the lab only)
set -uo pipefail
: "${OUT:=/results/wg}" "${WG_MTU:=1280}" "${CPUS_TOOL:=16-19}" "${CPUS_SRV:=12,13}" "${CPUS_CLI:=14,15}"
export OUT CPUS_TOOL CPUS_SRV CPUS_CLI
mkdir -p $OUT
mode=${1:?run|direct}; label=${2:?label}
T="ip netns exec cli taskset -c $CPUS_TOOL /opt/bin/labtool"
log() { python3 - "$label" "$1" "$2" <<'PY' >> $OUT/wg.jsonl
import sys,json
label,kind,res=sys.argv[1:]
try: r=json.loads(res.strip().splitlines()[-1])
except Exception: r={"raw":res[-200:]}
print(json.dumps({"label":label,"kind":kind,**r}))
PY
}
if [ $mode = run ]; then
  export CLI_TOP='forward:
  - {listen: "127.0.0.1:51922", target: "127.0.0.1:51820", protocol: "udp"}'
  /opt/lab.sh up >/dev/null || { echo "lab up failed"; exit 1; }
  ENDPOINT=127.0.0.1:51922
else
  RTT_MS=${RTT_MS:-20} LOSS=${LOSS:-0} /opt/lab.sh up >/dev/null; pkill -f "[p]aqet-(base|new|prod|rc) run" || true
  ENDPOINT=10.9.0.2:51820
fi
SK=$(wg genkey); CK=$(wg genkey)
ip netns exec srv bash -c "ip link add wgs type wireguard && ip addr add 10.200.0.1/30 dev wgs && wg set wgs private-key <(echo $SK) listen-port 51820 peer $(echo $CK | wg pubkey) allowed-ips 10.200.0.2/32 && ip link set wgs mtu $WG_MTU up"
ip netns exec cli bash -c "ip link add wgc type wireguard && ip addr add 10.200.0.2/30 dev wgc && wg set wgc private-key <(echo $CK) peer $(echo $SK | wg pubkey) endpoint $ENDPOINT allowed-ips 10.200.0.1/32 persistent-keepalive 15 && ip link set wgc mtu $WG_MTU up"
ip netns exec srv taskset -c $CPUS_TOOL /opt/bin/labtool serve -listen 10.200.0.1:7000 >/dev/null 2>&1 &
ip netns exec srv taskset -c $CPUS_TOOL /opt/bin/labtool udpecho -listen 10.200.0.1:7001 >/dev/null 2>&1 &
# handshake
t0=$(date +%s.%N); ok=0
for i in $(seq 1 60); do ip netns exec cli ping -c1 -W1 10.200.0.1 >/dev/null 2>&1 && { ok=1; break; }; done
echo "{\"label\":\"$label\",\"kind\":\"handshake\",\"ok\":$ok,\"seconds\":$(echo "$(date +%s.%N) - $t0" | bc)}" >> $OUT/wg.jsonl
[ $ok = 1 ] || { cat /run/lab/cli.log | tail -5; /opt/lab.sh down; exit 1; }
# 1) ICMP through the tunnel: RTT, jitter, loss
p=$(ip netns exec cli ping -c 200 -i 0.1 -W 3 10.200.0.1 2>&1 | tail -2)
python3 - "$label" "$p" <<'PY' >> $OUT/wg.jsonl
import sys,re,json
label,p=sys.argv[1:]
m=re.search(r'(\d+) packets transmitted, (\d+) received.*?(\d+(?:\.\d+)?)% packet loss',p.replace("\n"," "))
r=re.search(r'= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)',p)
print(json.dumps({"label":label,"kind":"ping","sent":int(m.group(1)),"recv":int(m.group(2)),"loss_pct":float(m.group(3)),"rtt_min":float(r.group(1)),"rtt_avg":float(r.group(2)),"rtt_max":float(r.group(3)),"rtt_mdev":float(r.group(4))} if m and r else {"label":label,"kind":"ping","raw":p}))
PY
# 2) UDP datagram semantics through the tunnel (inner UDP, sizes 64-1200, boundaries/order/dup/loss)
log udp-inner "$($T udpgen -target 10.200.0.1:7001 -n 20000 -usize 0 -pps 1500 2>&1 | tail -1)"
ticks() { local t=0 p f; for p in $(pgrep -f "run -c /run/lab/$1.yaml"); do read -r -a f < /proc/$p/stat; t=$(( t + f[13] + f[14] )); done; echo $t; }
cpu_run() { # kind args... : runs a transfer and records paqet CPU s/Gbit (client+server processes) next to the goodput
  local kind=$1; shift; local c0 s0 out c1 s1; c0=$(ticks cli); s0=$(ticks srv)
  out=$($T fetch "$@" 2>&1 | tail -1); c1=$(ticks cli); s1=$(ticks srv)
  python3 - "$kind" "$out" $((c1-c0)) $((s1-s0)) <<'PY' >> $OUT/wg.jsonl.tmp
import sys,json
k,o,c,s=sys.argv[1:]
try: r=json.loads(o)
except Exception: r={"raw":o[-120:]}
g=r.get("bytes",0)*8/1e9
r.update(kind=k+"-cpu",cli_cpu_s_per_gbit=(int(c)/100)/g if g else None,srv_cpu_s_per_gbit=(int(s)/100)/g if g else None)
print(json.dumps(r))
PY
}
# 3) TCP inside the tunnel, both directions, sha256 verified; 1 and 4 flows
for dir in down up; do
  [ $mode = run ] && cpu_run tcp-$dir-cpu -socks direct -target 10.200.0.1:7000 -dir $dir -size 33554432 -conns 2 -repeat 1
  log tcp-$dir-x1 "$($T fetch -socks direct -target 10.200.0.1:7000 -dir $dir -size 33554432 -conns 1 -repeat 1 2>&1 | tail -1)"
  log tcp-$dir-x4 "$($T fetch -socks direct -target 10.200.0.1:7000 -dir $dir -size 16777216 -conns 4 -repeat 1 2>&1 | tail -1)"
done
# 4) small request/response latency under idle and under load
log rr-idle "$($T rr -socks direct -target 10.200.0.1:7000 -dur 20s -interval 200ms 2>&1 | tail -1)"
( $T fetch -socks direct -target 10.200.0.1:7000 -dir down -size 33554432 -conns 2 -repeat 0 -dur 25s >/dev/null 2>&1 & )
sleep 2; log rr-loaded "$($T rr -socks direct -target 10.200.0.1:7000 -dur 20s -interval 200ms 2>&1 | tail -1)"
sleep 5
if [ $mode = run ]; then rss=$(for r in cli srv; do awk '/VmHWM/{print $2}' /proc/$(pgrep -f "[p]aqet-.* run -c /run/lab/$r.yaml" | tail -1)/status 2>/dev/null; done | tr '\n' ' '); echo "{\"label\":\"$label\",\"kind\":\"rss-peak-kb\",\"cli_srv\":\"$rss\"}" >> $OUT/wg.jsonl; fi
[ -f $OUT/wg.jsonl.tmp ] && sed "s/^{/{\"label\":\"$label\",/" $OUT/wg.jsonl.tmp >> $OUT/wg.jsonl && rm -f $OUT/wg.jsonl.tmp
ip netns exec cli wg show wgc transfer | awk '{print "{\"label\":\"'$label'\",\"kind\":\"wg-transfer\",\"rx\":"$2",\"tx\":"$3"}"}' >> $OUT/wg.jsonl
/opt/lab.sh down
