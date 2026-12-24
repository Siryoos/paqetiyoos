#!/usr/bin/env bash
# Reliability scenarios on the real pcap path. Every transfer is sha256-verified by labtool.
# Output: $OUT/scenarios.jsonl  (one JSON per scenario: name, parameters, labtool result, derived verdict inputs)
# usage: scenarios.sh [scenario ...]   (default: all)
# shellcheck source=lab/cpus.sh
. "$(dirname "$0")/cpus.sh"
export BIN=${BIN:-/opt/bin/paqet-new} OUT=${OUT:-/results/scen}
mkdir -p $OUT; L=/opt/lab.sh; T="ip netns exec cli taskset -c $CPUS_TOOL /opt/bin/labtool"
rec() { python3 - "$1" "$2" "$3" <<'PY' >> $OUT/scenarios.jsonl
import sys,json
name,params,res=sys.argv[1:]
try: r=json.loads(res.strip().splitlines()[-1])
except Exception: r={"raw":res[-200:]}
print(json.dumps({"scenario":name,"params":params,**r}))
PY
}
rss() { for r in srv cli; do ps -o rss= -p $(pgrep -f "run -c /run/lab/$r.yaml" | head -1) 2>/dev/null; done | tr '\n' ' '; }
ctr() { ip netns exec $1 bash -c "exec 3<>/dev/tcp/127.0.0.1/$2; printf 'GET /metrics HTTP/1.0\r\n\r\n' >&3; cat <&3" | grep -E "^paqet_(goroutines|process_resident_memory_bytes|process_open_fds|session_state|session_streams_killed_total|session_recoveries_total|tx_queue_full_dropped_total)" | tr '\n' ' '; }
up() { RTT_MS=${1:-50} LOSS=${2:-0} JITTER_MS=${3:-2} RATE_UP=${4:-100} RATE_DOWN=${4:-100} LOG=warn $L up >/dev/null || { echo "up failed"; return 1; }; }

s_concurrent() { for n in 8 32 128; do up 50 0.2; r=$($T fetch -dir down -size 2097152 -conns $n -repeat 0 -dur 40s); rec concurrent "conns=$n rtt=50 loss=0.2 size=2MiB dur=40s" "$r"; echo "  after: $(ctr srv 9101)"; $L down; done; }
s_burst() { up 50 0.2; for i in 1 2 3 4 5; do sleep 8; r=$($T fetch -dir down -size 1048576 -conns 128 -repeat 1); rec burst "round=$i conns=128 size=1MiB after_idle=8s" "$r"; done; $L down; }
s_idle() { up 50 0; for i in 1 2 3 4 5; do sleep 60; r=$(TIMELINE= $T rr -dur 3s -interval 500ms); rec idle "idle_minutes=$i probe" "$r"; done; echo "  state: $(ctr srv 9101) | $(ctr cli 9100)"; $L down; }
s_slow() { for prof in "300 2 2" "150 1 5" "400 5 1"; do set -- $prof; up $1 $2 5 $3; r=$($T fetch -dir down -size 2097152 -conns 2 -repeat 2); rec slow "rtt=$1 loss=$2 rate=$3Mbit down" "$r"; r=$($T fetch -dir up -size 1048576 -conns 2 -repeat 2); rec slow "rtt=$1 loss=$2 rate=$3Mbit up" "$r"; $L down; done; }
outage() { # name seconds : blackhole client->server frames for N seconds in the middle of a 60 s probe + transfer load
  local name=$1 secs=$2; up 50 0.2
  $T fetch -dir down -size 1048576 -conns 4 -repeat 0 -dur $((secs+55))s > $OUT/$name.fetch.json &
  (sleep 20; $L netem 50 100; sleep $secs; $L netem 50 0.2; echo end > $OUT/$name.end) &   # pcap injection bypasses netfilter, so blackhole with netem loss 100%
  TIMELINE=1 $T rr -dur $((secs+50))s -interval 250ms 2> $OUT/$name.timeline > $OUT/$name.rr.json
  wait
  python3 - $name $secs "$OUT" <<'PY' >> $OUT/scenarios.jsonl
import sys,json
name,secs,out=sys.argv[1],float(sys.argv[2]),sys.argv[3]
rows=[l.split() for l in open(f"{out}/{name}.timeline") if l.startswith("T ")]
t=[(float(r[1]),r[2]=="true") for r in rows]
a,b=20.0,20.0+secs
after=[x for x,ok in t if x>=b and ok]; rec=(after[0]-b) if after else None
fail_in=sum(1 for x,ok in t if a<=x<=b and not ok)
fetch=json.loads(open(f"{out}/{name}.fetch.json").read().strip().splitlines()[-1])
print(json.dumps({"scenario":name,"outage_s":secs,"first_success_after_outage_s":rec,"probe_fail_during":fail_in,"probe_total":len(t),"fetch_ok":fetch["ok"],"fetch_fail":fetch["fail"],"mbps":fetch["goodput_mbps"],"post":None}))
PY
  echo "  state: $(ctr cli 9100)"; $L down
}
s_interrupt() { outage outage-5s 5; outage outage-20s 20; outage outage-60s 60; }
s_route() { up 50 0.2; ( sleep 15; $L netem 250 2; sleep 25; $L netem 20 0 ) & r=$($T fetch -dir down -size 2097152 -conns 4 -repeat 0 -dur 60s); wait; rec route-change "rtt 50->250ms(+2% loss)@15s ->20ms@40s" "$r"; $L down; }
s_flap() { up 50 0.2; ( sleep 15; ip netns exec cli ip link set c0 down; sleep 4; ip netns exec cli ip link set c0 up ) & r=$($T fetch -dir down -size 1048576 -conns 4 -repeat 0 -dur 50s); wait; rec link-flap "client iface down 4s @15s" "$r"; echo "  state: $(ctr cli 9100)"; $L down; }
s_srvrestart() { up 50 0.2; $T fetch -dir down -size 1048576 -conns 4 -repeat 0 -dur 60s > $OUT/srvrestart.fetch.json & 
  ( sleep 20; pkill -f "[p]aqet-(base|new|rc) run -c /run/lab/srv.yaml"; sleep 2; ip netns exec srv taskset -c $CPUS_SRV $BIN run -c /run/lab/srv.yaml >/run/lab/srv2.log 2>&1 & ) &
  TIMELINE=1 $T rr -dur 60s -interval 250ms 2> $OUT/srvrestart.timeline > /dev/null; wait
  python3 - $OUT <<'PY' >> $OUT/scenarios.jsonl
import sys,json
out=sys.argv[1]
t=[(float(r[1]),r[2]=="true") for r in (l.split() for l in open(f"{out}/srvrestart.timeline") if l.startswith("T "))]
first=[x for x,ok in t if x>=22 and ok]; f=json.loads(open(f"{out}/srvrestart.fetch.json").read().strip().splitlines()[-1])
print(json.dumps({"scenario":"server-restart","killed_at_s":20,"first_success_after_restart_s":(first[0]-22) if first else None,"fetch_ok":f["ok"],"fetch_fail":f["fail"]}))
PY
  echo "  state: $(ctr cli 9100)"; $L down; }
s_integrity() { up 80 1 8; r=$($T fetch -dir down -size 67108864 -conns 4 -repeat 2); rec integrity-down "4x64MiB x2 rtt=80 loss=1 jitter=8" "$r"; r=$($T fetch -dir up -size 67108864 -conns 4 -repeat 2); rec integrity-up "4x64MiB x2 rtt=80 loss=1 jitter=8" "$r"; $L down; }
s_leak() { up 50 0.2; echo "  start: $(ctr srv 9101) | $(ctr cli 9100)"; for i in 1 2 3; do $T fetch -dir down -size 524288 -conns 32 -repeat 0 -dur 60s >/dev/null; sleep 20; echo "  after round $i (idle 20s): $(ctr srv 9101) | $(ctr cli 9100)"; done; $L down; }
list=${*:-concurrent burst idle slow interrupt route flap srvrestart integrity leak}
for s in $list; do echo "== $s"; s_$s; done
