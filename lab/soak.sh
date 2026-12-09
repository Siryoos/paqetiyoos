#!/usr/bin/env bash
# 72-hour soak on the Homelab host (docker only). DE1-equivalent: de1-srv (2 CPU / 2 GiB + 0.4 CPU / 400 MB competitor),
# lab-cli, lab-sink, RC binary baked into image paqet-lab:rc1 as /opt/bin/paqet-rc. Prod-parity config, 93 ms RTT, 100 Mbit, 0.2% loss.
# usage: soak.sh start [hours]   (detached)  |  soak.sh status  |  soak.sh stop
# State dir: $SOAK_DIR (default ~/paqet-lab-results/soak-rc1): start.epoch, hours, samples.csv, events.jsonl, load.jsonl, driver.log, STOPPED/FINISHED
set -u
D=$(cd "$(dirname "$0")" && pwd); SOAK_DIR=${SOAK_DIR:-$HOME/paqet-lab-results/soak-rc1}; mkdir -p "$SOAK_DIR"
SUB=172.29.77; BIN=/opt/bin/paqet-rc
export IMG=${IMG:-paqet-lab:rc1} BIN RTT_MS=93 JITTER_MS=1 LOSS=0.2 RATE_UP=100 RATE_DOWN=100 OUT=$SOAK_DIR
export SRV_SND=2048 SRV_RCV=2048 CLI_SND=2048 CLI_RCV=2048 MTU=1400 LOG=warn
now() { date +%s; }
ev() { printf '{"t":%d,"elapsed_s":%d,"event":"%s","detail":"%s"}\n' "$(now)" "$(( $(now) - $(cat $SOAK_DIR/start.epoch) ))" "$1" "${2:-}" >> $SOAK_DIR/events.jsonl; }
ex() { local c=$1; shift; docker exec "$c" "$@"; }
alive() { [ ! -f $SOAK_DIR/STOPPED ] && [ $(( $(now) - $(cat $SOAK_DIR/start.epoch) )) -lt $(python3 -c "print(int(float(open('$SOAK_DIR/hours').read())*3600))") ]; }
mscrape() { ex "$1" bash -c "exec 3<>/dev/tcp/127.0.0.1/$2; printf 'GET /metrics HTTP/1.0\\r\\n\\r\\n' >&3; cat <&3" 2>/dev/null | awk '/^paqet_goroutines /{g=$2} /^paqet_process_open_fds /{f=$2} /^paqet_tx_queue_full_dropped_total /{t=$2} /^paqet_session_recoveries_total/{r+=$2} /^paqet_kcp_retrans_segs /{x=$2} /^paqet_kcp_out_segs /{o=$2} END{print g+0,f+0,t+0,r+0,x+0,o+0}'; }
proc() { ex "$1" bash -c 'p=$(pgrep -f "[p]aqet-rc run -c" | head -1); [ -n "$p" ] && { read -r -a f < /proc/$p/stat; echo $(awk "/VmRSS/{print \$2}" /proc/$p/status) $(( ${f[13]} + ${f[14]} )); } || echo "0 0"'; }
sampler() { echo "epoch,srv_rss_kb,srv_ticks,cli_rss_kb,cli_ticks,srv_goroutines,srv_fds,srv_txdrop,srv_recov,srv_retrans,srv_out,cli_goroutines,cli_fds,cli_txdrop,cli_recov,cli_retrans,cli_out,cgroup_mem_bytes,cgroup_throttled" > $SOAK_DIR/samples.csv
  while alive; do
    s=$(proc de1-srv); c=$(proc lab-cli); ms=$(mscrape de1-srv 9101); mc=$(mscrape lab-cli 9100)
    cm=$(ex de1-srv cat /sys/fs/cgroup/memory.current 2>/dev/null || echo 0); th=$(ex de1-srv awk '/nr_throttled/{print $2}' /sys/fs/cgroup/cpu.stat 2>/dev/null || echo 0)
    echo "$(now),$(echo $s | tr ' ' ','),$(echo $c | tr ' ' ','),$(echo $ms | tr ' ' ','),$(echo $mc | tr ' ' ','),$cm,$th" >> $SOAK_DIR/samples.csv
    sleep 30; done; }
load() { # label args... -> one JSON line in load.jsonl
  local label=$1; shift
  local out; out=$(ex lab-cli /opt/bin/labtool fetch -target $SUB.4:7000 "$@" 2>&1 | tail -1)
  python3 - "$label" "$out" <<'PY' >> $SOAK_DIR/load.jsonl
import sys,json,time
l,o=sys.argv[1:]
try: r=json.loads(o)
except Exception: r={"raw":o[-200:],"ok":0,"fail":-1}
r.update(label=l,t=int(time.time())); print(json.dumps(r))
PY
}
netem_set() { RTT_MS=93 LOSS=$1 "$D/de1.sh" netem; }
srv_restart() { # pkill -x (exact process name): a pkill -f pattern also matches this very bash -c line and kills it before the server restarts
  ex de1-srv bash -c "pkill -x paqet-rc; sleep 2; nohup $BIN run -c /tmp/srv.yaml >>/tmp/srv.log 2>&1 &"; sleep 1; ex de1-srv pgrep -x paqet-rc >/dev/null || ev SERVER_RESTART_FAILED; }
check_alive_proc() { for c in de1-srv lab-cli; do ex $c pgrep -f '[p]aqet-rc run -c' >/dev/null || { ev PROCESS_DEAD $c; return 1; }; done; }
driver() {
  ev START "hours=$(cat $SOAK_DIR/hours)"
  "$D/de1.sh" up >> $SOAK_DIR/driver.log 2>&1 || { ev SETUP_FAILED; touch $SOAK_DIR/STOPPED; return; }
  ex de1-srv /opt/bin/paqet-rc version | head -3 | tr '\n' ' ' > $SOAK_DIR/binary.txt; ex de1-srv sha256sum /opt/bin/paqet-rc >> $SOAK_DIR/binary.txt
  sampler & SPID=$!
  cyc=${CYC0:-0}   # CYC0 only for targeted smoke tests
  while alive; do
    cyc=$((cyc+1)); ev CYCLE "$cyc"
    check_alive_proc || { ev ABORT_PROCESS_DEAD "cycle $cyc"; break; }
    load "c$cyc-down4" -dir down -conns 4 -size 8388608 -repeat 0 -dur 120s
    load "c$cyc-up4"   -dir up   -conns 4 -size 8388608 -repeat 0 -dur 120s
    load "c$cyc-many"  -dir down -conns 64 -size 262144 -repeat 0 -dur 45s
    # faults are injected UNDER load (a background 2-stream transfer); failures in that transfer are expected and counted separately
    inj_load() { load "c$cyc-inj-under-fault" -dir down -conns 2 -size 1048576 -repeat 0 -dur ${1}s & ILP=$!; sleep 8; }
    case $((cyc % 8)) in
      1) ev INJECT outage-5s;  inj_load 40;  netem_set 100; sleep 5;  netem_set 0.2; wait $ILP ;;
      2) ev INJECT outage-20s; inj_load 60;  netem_set 100; sleep 20; netem_set 0.2; wait $ILP ;;
      3) ev INJECT outage-60s; inj_load 110; netem_set 100; sleep 60; netem_set 0.2; wait $ILP ;;
      4) ev INJECT link-flap;  inj_load 40;  ex lab-cli ip link set eth0 down; sleep 4; ex lab-cli ip link set eth0 up; wait $ILP ;;
      5) ev INJECT server-restart; inj_load 60; srv_restart; wait $ILP ;;
      6) ev INJECT idle-10min; sleep 600 ;;
    esac
    load "c$cyc-post-inject-down" -dir down -conns 2 -size 4194304 -repeat 1
    ev CYCLE_END "$cyc"
  done
  kill $SPID 2>/dev/null
  if [ -f $SOAK_DIR/STOPPED ]; then ev STOPPED_EARLY; else ev FINISHED_TIME_ELAPSED; touch $SOAK_DIR/FINISHED; fi
}
case "${1:-}" in
  start) [ -f $SOAK_DIR/start.epoch ] && { echo "soak already started (state in $SOAK_DIR); stop and move the dir first"; exit 1; }
    echo "${2:-72}" > $SOAK_DIR/hours; now > $SOAK_DIR/start.epoch
    nohup "$0" _driver >> $SOAK_DIR/driver.log 2>&1 < /dev/null & echo "soak started, $(cat $SOAK_DIR/hours) h, state $SOAK_DIR" ;;
  _driver) driver ;;
  status) python3 "$D/soak-report.py" "$SOAK_DIR" ;;
  stop) touch $SOAK_DIR/STOPPED ;;
  *) echo "usage: soak.sh start [hours] | status | stop"; exit 2 ;;
esac
