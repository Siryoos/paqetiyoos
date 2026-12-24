#!/usr/bin/env bash
# Network laboratory driver. Runs INSIDE the lab container (needs NET_ADMIN, SYS_ADMIN).
# Creates two network namespaces (cli, srv) joined by a veth pair with tc-netem
# impairments, runs real paqet client/server (pcap raw-TCP path) and labtool.
#
# usage: lab.sh up|down|run ...   (all parameters via environment, see below)
#   RTT_MS=100 JITTER_MS=5 LOSS=1 RATE_UP=100 RATE_DOWN=100 (Mbit/s, 0=unlimited) QLIM=2000
#   BIN=/opt/bin/paqet-new  KEY=...  KCP_MODE=fast CLI_SND CLI_RCV SRV_SND SRV_RCV DSHARD PSHARD MTU CONN
#   CPUS_SRV= CPUS_CLI= CPUS_TOOL=   (taskset lists; defaults depend on nproc, see cpus.sh)
set -euo pipefail
: "${BIN:=/opt/bin/paqet-new}" "${SRV_BIN:=${BIN:-/opt/bin/paqet-new}}" "${CLI_BIN:=${BIN:-/opt/bin/paqet-new}}" "${RTT_MS:=20}" "${JITTER_MS:=0}" "${LOSS:=0}" "${RATE_UP:=100}" "${RATE_DOWN:=100}"
: "${QLIM:=3000}" "${KEY:=lab-secret-key}" "${KCP_MODE:=fast}" "${CONN:=1}" "${BLOCK:=aes}"
# shellcheck source=lab/cpus.sh
. "$(dirname "$0")/cpus.sh"
: "${OUT:=/results}" "${EXTRA_KCP:=}" "${EXTRA_TOP:=}"
CMAC=02:00:00:00:00:01; SMAC=02:00:00:00:00:02
# KCP_PROD=1 reproduces the live DE1<->arvan paqet client config (mode manual: nodelay 1, interval 10, resend 1, nc 1,
# acknodelay, mtu 1400, snd/rcv window 2048 both ends). Combine with BIN=/opt/bin/paqet-prod to reproduce production.
if [ -n "${KCP_PROD:-}" ]; then
  KCP_MODE=manual; MTU=1400; CLI_SND=2048; CLI_RCV=2048; SRV_SND=2048; SRV_RCV=2048
  EXTRA_KCP=$'    nodelay: 1\n    interval: 10\n    resend: 1\n    nocongestion: 1\n    wdelay: false\n    acknodelay: true'${EXTRA_KCP:+$'\n'$EXTRA_KCP}
fi
W=/run/lab; mkdir -p $W $OUT

netem() { # ns dev rate_mbit
  local rate=""; [ "$3" != 0 ] && rate="rate ${3}mbit"
  local d=$(( RTT_MS / 2 ))
  local j=""; [ "$JITTER_MS" != 0 ] && j="${JITTER_MS}ms distribution normal"
  ip netns exec $1 tc qdisc replace dev $2 root netem delay ${d}ms $j loss ${LOSS}% limit $QLIM $rate
}

down() {
  pkill -f "[p]aqet-(base|new|prod|rc|x) run" 2>/dev/null || true; pkill -f "[l]abtool" 2>/dev/null || true
  ip netns del cli 2>/dev/null || true; ip netns del srv 2>/dev/null || true; sleep 0.3
}

up() {
  down
  ip netns add cli; ip netns add srv
  ip link add c0 type veth peer name s0
  ip link set c0 netns cli; ip link set s0 netns srv
  ip -n cli link set c0 address $CMAC; ip -n srv link set s0 address $SMAC
  ip -n cli addr add 10.9.0.1/24 dev c0; ip -n srv addr add 10.9.0.2/24 dev s0
  for n in cli srv; do ip -n $n link set lo up; done
  ip -n cli link set c0 up; ip -n srv link set s0 up
  ip netns exec cli ethtool -K c0 tso off gso off gro off rx off tx off >/dev/null 2>&1 || true
  ip netns exec srv ethtool -K s0 tso off gso off gro off rx off tx off >/dev/null 2>&1 || true
  # keep the kernel out of the fake TCP flows (README iptables rules)
  ip netns exec srv iptables -t raw -A PREROUTING -p tcp --dport 9999 -j NOTRACK
  ip netns exec srv iptables -t raw -A OUTPUT -p tcp --sport 9999 -j NOTRACK
  ip netns exec srv iptables -t mangle -A OUTPUT -p tcp --sport 9999 --tcp-flags RST RST -j DROP
  ip netns exec cli iptables -t mangle -A OUTPUT -p tcp --tcp-flags RST RST -j DROP
  netem cli c0 $RATE_UP; netem srv s0 $RATE_DOWN
}

kcpblock() { # role snd rcv
  cat <<Y
transport:
  protocol: kcp
  conn: $CONN
${CONNECT_ACK:+  connect_ack: true}
  kcp:
    mode: $KCP_MODE
    key: $KEY
    block: $BLOCK
${2:+    sndwnd: $2}
${3:+    rcvwnd: $3}
${MTU:+    mtu: $MTU}
${DSHARD:+    dshard: $DSHARD}
${PSHARD:+    pshard: $PSHARD}
${SMUXBUF:+    smuxbuf: $SMUXBUF}
${STREAMBUF:+    streambuf: $STREAMBUF}
${REPLAY_GUARD:+    replay_guard: true}
$EXTRA_KCP
Y
}

start() {
  RFLINE=""; [ -n "${CLI_RF:-}" ] && RFLINE="  tcp: {remote_flag: [\"$CLI_RF\"]}"
  cat > $W/srv.yaml <<Y
role: server
log: {level: ${LOG:-warn}}
listen: {addr: ":9999"}
network:
  interface: s0
  ipv4: {addr: "10.9.0.2:9999", router_mac: "$CMAC"}
${PACE_MBPS:+  pace_mbps: $PACE_MBPS}
$(kcpblock srv "${SRV_SND:-}" "${SRV_RCV:-}")
metrics: {listen: "127.0.0.1:9101", pprof: true}
$EXTRA_TOP
${SRV_TOP:-}
Y
  cat > $W/cli.yaml <<Y
role: client
log: {level: ${LOG:-warn}}
socks5: [{listen: "127.0.0.1:1080"}]
network:
  interface: c0
  ipv4: {addr: "10.9.0.1:0", router_mac: "$SMAC"}
${PACE_MBPS:+  pace_mbps: $PACE_MBPS}
$RFLINE
server: {addr: "10.9.0.2:9999"}
$(kcpblock cli "${CLI_SND:-}" "${CLI_RCV:-}")
metrics: {listen: "127.0.0.1:9100", pprof: true}
$EXTRA_TOP
${CLI_TOP:-}
Y
  # empty-valued optional keys must not appear
  sed -i -E '/^(sndwnd|rcvwnd): *$/d; /^[[:space:]]*(sndwnd|rcvwnd): *$/d' $W/cli.yaml $W/srv.yaml
  ip netns exec srv taskset -c $CPUS_TOOL /opt/bin/labtool serve -listen 10.9.0.2:7000 >$W/labtool-serve.log 2>&1 &
  ip netns exec srv taskset -c $CPUS_SRV $SRV_BIN run -c $W/srv.yaml >$W/srv.log 2>&1 &
  sleep 1
  ip netns exec cli taskset -c $CPUS_CLI $CLI_BIN run -c $W/cli.yaml >$W/cli.log 2>&1 &
  for i in $(seq 1 50); do
    ip netns exec cli bash -c 'exec 3<>/dev/tcp/127.0.0.1/1080' 2>/dev/null && return 0; sleep 0.2
  done
  echo "client did not come up"; cat $W/cli.log $W/srv.log; return 1
}

cpu_ticks() { # pid-pattern -> utime+stime ticks summed
  local t=0; for p in $(pgrep -f "$1"); do read -r -a f < /proc/$p/stat; t=$(( t + f[13] + f[14] )); done; echo $t
}

# run <label> <labtool fetch args...>: runs one measured fetch and records goodput + CPU/Mbit
snap() { # srv-side kcp counters + shaper drops: "out retrans lost drops"
  ip netns exec srv bash -c 'exec 3<>/dev/tcp/127.0.0.1/9101; printf "GET /metrics HTTP/1.0\r\n\r\n" >&3; cat <&3' 2>/dev/null | awk '/^paqet_kcp_out_segs /{o=$2} /^paqet_kcp_retrans_segs /{r=$2} /^paqet_kcp_lost_segs /{l=$2} END{printf "%d %d %d ", o,r,l}'
  ip netns exec srv tc -s qdisc show dev s0 | awk '/dropped/{gsub(",","");for(i=1;i<=NF;i++) if($i ~ /dropped/){print $(i+1); exit}}'
}

measure() {
  local label=$1; shift
  local k0 k1; k0=$(snap)
  local c0 s0 c1 s1; c0=$(cpu_ticks "run -c $W/cli"); s0=$(cpu_ticks "run -c $W/srv")
  local out; out=$(ip netns exec cli taskset -c $CPUS_TOOL /opt/bin/labtool fetch "$@")
  c1=$(cpu_ticks "run -c $W/cli"); s1=$(cpu_ticks "run -c $W/srv"); k1=$(snap)
  local hz; hz=$(getconf CLK_TCK)
  python3 - "$label" "$out" "$(( c1 - c0 ))" "$(( s1 - s0 ))" "$hz" "$k0" "$k1" <<'PY' | tee -a $OUT/results.jsonl
import sys,json
label,out,c,s,hz,k0,k1=sys.argv[1:]
r=json.loads(out); hz=int(hz)
try:
    a=[int(x) for x in k0.split()]; b=[int(x) for x in k1.split()]
    r.update(srv_out_segs=b[0]-a[0], srv_retrans_segs=b[1]-a[1], srv_lost_segs=b[2]-a[2], shaper_dropped=b[3]-a[3])
except Exception: pass
mbit=r["bytes"]*8/1e6
r.update(label=label, cli_cpu_s=int(c)/hz, srv_cpu_s=int(s)/hz,
  cli_cpu_s_per_gbit=(int(c)/hz)/(mbit/1000) if mbit else None,
  srv_cpu_s_per_gbit=(int(s)/hz)/(mbit/1000) if mbit else None)
print(json.dumps(r))
PY
}

case "${1:-}" in
  netem) shift; RTT_MS=${1:?rtt} LOSS=${2:-0}; RATE_UP=${3:-$RATE_UP}; RATE_DOWN=${3:-$RATE_DOWN}; netem cli c0 $RATE_UP; netem srv s0 $RATE_DOWN ;;
  up) up; start ;;
  down) down ;;
  measure) shift; measure "$@" ;;
  *) echo "usage: lab.sh up|down|measure <label> <labtool args>"; exit 2 ;;
esac
