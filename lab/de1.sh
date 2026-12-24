#!/usr/bin/env bash
# DE1-equivalent laboratory: runs on the Homelab HOST (needs docker only).
#   de1-srv : paqet server, cgroup-limited to 2 vCPU / 2 GB RAM (+ optional competing workload inside the same cgroup)
#   lab-cli : paqet client + SOCKS load generator   (separate cgroup)
#   lab-sink: destination servers (outside the DE1 cgroup, as real internet destinations are)
# All three sit on an isolated docker bridge; tc-netem is applied ONLY to paqet's client<->server frames.
# usage: de1.sh up | down | start | measure <label> <labtool args> | sample | exec <cli|srv|sink> cmd...
set -euo pipefail
IMG=${IMG:-paqet-lab:6}; NET=paqet-lab-net; SUB=172.29.77
: "${BIN:=/opt/bin/paqet-new}" "${RTT_MS:=20}" "${JITTER_MS:=0}" "${LOSS:=0}" "${RATE_UP:=100}" "${RATE_DOWN:=100}"
: "${QLIM:=3000}" "${KEY:=lab-secret-key}" "${KCP_MODE:=fast}" "${CONN:=1}" "${BLOCK:=aes}"
: "${COMPETE_CPU:=0.4}" "${COMPETE_MEM:=400}" "${OUT:=$HOME/paqet-lab-results}" "${EXTRA_TOP:=}" "${EXTRA_KCP:=}"
mkdir -p "$OUT"
ex() { local c=$1; shift; docker exec -i "$c" "$@"; }
mac() { ex "$1" cat /sys/class/net/eth0/address; }

down() { docker rm -f de1-srv lab-cli lab-sink >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; }

up() {
  down
  docker network create --internal --subnet $SUB.0/24 $NET >/dev/null
  local common="--rm=false --network $NET --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_PTRACE --security-opt apparmor=unconfined --pids-limit 4096"
  docker run -d --name de1-srv $common --ip $SUB.2 --cpus 2 --memory 2g --memory-swap 2g --cpuset-cpus ${DE1_CPUSET:-12-15} $IMG sleep infinity >/dev/null
  docker run -d --name lab-cli $common --ip $SUB.3 --cpus 4 --memory 4g --memory-swap 4g --cpuset-cpus ${CLI_CPUSET:-16-19} $IMG sleep infinity >/dev/null
  docker run -d --name lab-sink $common --ip $SUB.4 --cpus 2 --memory 2g --cpuset-cpus ${CLI_CPUSET:-16-19} $IMG sleep infinity >/dev/null
  for c in de1-srv lab-cli; do
    ex $c ethtool -K eth0 tso off gso off gro off >/dev/null 2>&1 || true
  done
  # keep the kernel out of the forged flows
  ex de1-srv iptables -t raw -A PREROUTING -p tcp --dport 9999 -j NOTRACK
  ex de1-srv iptables -t raw -A OUTPUT -p tcp --sport 9999 -j NOTRACK
  ex de1-srv iptables -t mangle -A OUTPUT -p tcp --sport 9999 --tcp-flags RST RST -j DROP
  ex lab-cli iptables -t mangle -A OUTPUT -p tcp --dport 9999 --tcp-flags RST RST -j DROP
  ex lab-cli iptables -t mangle -A OUTPUT -p tcp --tcp-flags RST RST -j DROP
  netem
  ex lab-sink bash -c "nohup /opt/bin/labtool serve -listen $SUB.4:7000 >/tmp/serve.log 2>&1 &"
}

netem() { # shape only the paqet client<->server frames
  local j=""; [ "$JITTER_MS" != 0 ] && j="${JITTER_MS}ms distribution normal"
  local half=$(( RTT_MS / 2 ))
  for side in cli:$SUB.2:$RATE_UP srv:$SUB.3:$RATE_DOWN; do
    IFS=: read -r who peer rate <<<"$side"; local c=lab-cli; [ $who = srv ] && c=de1-srv
    local r=""; [ "$rate" != 0 ] && r="rate ${rate}mbit"
    ex $c tc qdisc del dev eth0 root 2>/dev/null || true
    ex $c tc qdisc add dev eth0 root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
    ex $c tc qdisc add dev eth0 parent 1:3 handle 30: netem delay ${half}ms $j loss ${LOSS}% limit $QLIM $r
    ex $c tc filter add dev eth0 protocol ip parent 1: prio 1 u32 match ip dst $peer/32 flowid 1:3
  done
}

cfg() { # role snd rcv
  cat <<Y
transport:
  protocol: kcp
  conn: $CONN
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
$EXTRA_KCP
Y
}

start() {
  local smac cmac; smac=$(mac de1-srv); cmac=$(mac lab-cli)
  { cat <<Y
role: server
log: {level: ${LOG:-warn}}
listen: {addr: ":9999"}
network:
  interface: eth0
  ipv4: {addr: "$SUB.2:9999", router_mac: "$cmac"}
Y
    cfg srv "${SRV_SND:-}" "${SRV_RCV:-}"
    echo 'metrics: {listen: "127.0.0.1:9101", pprof: true}'; echo "$EXTRA_TOP"; } | ex de1-srv bash -c 'cat > /tmp/srv.yaml'
  { cat <<Y
role: client
log: {level: ${LOG:-warn}}
socks5: [{listen: "127.0.0.1:1080"}]
network:
  interface: eth0
  ipv4: {addr: "$SUB.3:0", router_mac: "$smac"}
server: {addr: "$SUB.2:9999"}
Y
    cfg cli "${CLI_SND:-}" "${CLI_RCV:-}"
    echo 'metrics: {listen: "127.0.0.1:9100", pprof: true}'; echo "$EXTRA_TOP"; } | ex lab-cli bash -c 'cat > /tmp/cli.yaml'
  ex de1-srv sed -i -E '/^ *(sndwnd|rcvwnd): *$/d' /tmp/srv.yaml
  ex lab-cli sed -i -E '/^ *(sndwnd|rcvwnd): *$/d' /tmp/cli.yaml
  ex de1-srv bash -c "pkill -f '[l]abtool burn' || true; nohup $BIN run -c /tmp/srv.yaml >/tmp/srv.log 2>&1 &"
  if [ "$COMPETE_CPU" != 0 ]; then ex de1-srv bash -c "nohup /opt/bin/labtool burn -duty $COMPETE_CPU -mem $COMPETE_MEM -procs 2 >/dev/null 2>&1 &"; fi
  sleep 1
  ex lab-cli bash -c "nohup $BIN run -c /tmp/cli.yaml >/tmp/cli.log 2>&1 &"
  for i in $(seq 1 50); do ex lab-cli bash -c 'exec 3<>/dev/tcp/127.0.0.1/1080' 2>/dev/null && return 0; sleep 0.2; done
  echo "client did not come up"; ex lab-cli cat /tmp/cli.log; ex de1-srv cat /tmp/srv.log; return 1
}

ticks() { ex "$1" bash -c 'for p in $(pgrep -f "[p]aqet-(base|new|prod|rc) run -c"); do read -r -a f < /proc/$p/stat; echo $(( ${f[13]} + ${f[14]} )); done | awk "{s+=\$1} END{print s+0}"'; }
throttled() { ex de1-srv awk '/nr_throttled|throttled_usec/{printf "%s=%s ",$1,$2}' /sys/fs/cgroup/cpu.stat; }
rss_kb() { ex "$1" bash -c 'for p in $(pgrep -f "[p]aqet-(base|new|prod|rc) run -c"); do awk "/VmHWM/{print \$2}" /proc/$p/status; done | awk "{s+=\$1} END{print s+0}"'; }

mscrape() { # container port -> "goroutines mallocs gc_cycles gc_pause_s heap_alloc_total fds tx_dropped"
  ex "$1" bash -c "exec 3<>/dev/tcp/127.0.0.1/$2; printf 'GET /metrics HTTP/1.0\\r\\n\\r\\n' >&3; cat <&3" 2>/dev/null | awk '/^paqet_goroutines /{g=$2} /^paqet_heap_mallocs_total /{m=$2} /^paqet_gc_cycles_total /{c=$2} /^paqet_gc_pause_total_seconds /{p=$2} /^paqet_heap_alloc_bytes_total /{a=$2} /^paqet_process_open_fds /{f=$2} /^paqet_tx_queue_full_dropped_total /{t=$2} END{print g+0, m+0, c+0, p+0, a+0, f+0, t+0}'
}
gpeak() { # container port seconds -> peak goroutines sampled each second
  local m=0 i g; for i in $(seq 1 $3); do g=$(mscrape $1 $2 | cut -d" " -f1); [ "${g:-0}" -gt "$m" ] && m=$g; sleep 1; done; echo $m
}

measure() {
  local label=$1; shift
  local ms0 ml0 ms1 ml1; ms0=$(mscrape de1-srv 9101 || echo "0 0 0 0 0 0 0"); ml0=$(mscrape lab-cli 9100 || echo "0 0 0 0 0 0 0")
  if [ -n "${STRACE:-}" ]; then ex de1-srv bash -c "pid=\$(pgrep -f '[p]aqet-(base|new|prod|rc) run -c' | head -1); nohup timeout ${STRACE} strace -c -f -p \$pid -o /tmp/strace.out >/dev/null 2>&1 &"; fi
  local c0 s0 c1 s1; c0=$(ticks lab-cli); s0=$(ticks de1-srv)
  local th0; th0=$(ex de1-srv awk '/nr_throttled/{print $2}' /sys/fs/cgroup/cpu.stat)
  local out; out=$(ex lab-cli /opt/bin/labtool fetch -target $SUB.4:7000 "$@")
  c1=$(ticks lab-cli); s1=$(ticks de1-srv)
  local th1; th1=$(ex de1-srv awk '/nr_throttled/{print $2}' /sys/fs/cgroup/cpu.stat)
  ms1=$(mscrape de1-srv 9101 || echo "0 0 0 0 0 0 0"); ml1=$(mscrape lab-cli 9100 || echo "0 0 0 0 0 0 0")
  python3 - "$label" "$out" "$(( c1 - c0 ))" "$(( s1 - s0 ))" "$(rss_kb lab-cli)" "$(rss_kb de1-srv)" "$(( th1 - th0 ))" "$ms0" "$ms1" "$ml0" "$ml1" <<'PY' | tee -a $OUT/de1-results.jsonl
import sys,json
label,out,c,s,rc,rs,th,ms0,ms1,ml0,ml1=sys.argv[1:]; hz=100
def dl(a,b):
    a=[float(x) for x in a.split()]; b=[float(x) for x in b.split()]
    return dict(goroutines_end=b[0], mallocs=b[1]-a[1], gc_cycles=b[2]-a[2], gc_pause_s=round(b[3]-a[3],4), alloc_bytes=b[4]-a[4], fds=b[5], tx_dropped=b[6]-a[6])
r=json.loads(out); mbit=r["bytes"]*8/1e6
r.update(label=label, cli_cpu_s=int(c)/hz, srv_cpu_s=int(s)/hz,
  cli_cpu_s_per_gbit=(int(c)/hz)/(mbit/1000) if mbit else None,
  srv_cpu_s_per_gbit=(int(s)/hz)/(mbit/1000) if mbit else None,
  srv=dl(ms0,ms1), cli=dl(ml0,ml1),
  cli_rss_peak_mb=int(rc or 0)/1024, srv_rss_peak_mb=int(rs or 0)/1024, srv_throttled_periods=int(th))
print(json.dumps(r))
PY
}

case "${1:-}" in
  up) up; start ;;
  down) down ;;
  start) start ;;
  netem) netem ;;
  measure) shift; measure "$@" ;;
  exec) shift; c=$1; shift; case $c in cli) c=lab-cli;; srv) c=de1-srv;; sink) c=lab-sink;; esac; ex $c "$@" ;;
  *) echo "usage"; exit 2 ;;
esac
