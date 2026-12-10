#!/usr/bin/env bash
# goroutine-diff.sh: differential goroutine profiles of the CLIENT across recovery, stream closure, interruption and idle.
# Runs in an isolated lab container (netns) with the RC binary; never touches a running soak. Snapshots are taken at IDLE after
# each group of cycles; `go tool pprof -base first last` shows what grew.  Output: $OUT/gr-<tag>/
set -uo pipefail
TAG=${1:?tag}; CYCLES=${CYCLES:-12}; OUT=${OUT:-/results}/gr-$TAG; mkdir -p $OUT
export BIN=${BIN:-/opt/bin/paqet-rc} RTT_MS=${RTT_MS:-93} JITTER_MS=1 LOSS=0.2 RATE_UP=100 RATE_DOWN=100 CLI_SND=2048 CLI_RCV=2048 SRV_SND=2048 SRV_RCV=2048 MTU=1400 LOG=warn
L=/opt/lab.sh
snap() { # label
  ip netns exec cli bash -c "exec 3<>/dev/tcp/127.0.0.1/9100; printf 'GET /debug/pprof/goroutine?debug=1 HTTP/1.0\r\n\r\n' >&3; cat <&3" 2>/dev/null | sed '1,/^\r\?$/d' > $OUT/$1.txt
  ip netns exec cli bash -c "cd /tmp && go tool pprof -proto -output $OUT/$1.pb.gz 'http://127.0.0.1:9100/debug/pprof/goroutine'" >/dev/null 2>&1
  local n m; n=$(head -1 $OUT/$1.txt | awk '{print $4}')
  m=$(ip netns exec cli bash -c "exec 3<>/dev/tcp/127.0.0.1/9100; printf 'GET /metrics HTTP/1.0\r\n\r\n' >&3; cat <&3" 2>/dev/null | awk '/^paqet_session_recoveries_total/{r=$2} /^paqet_session_streams_killed_total/{k=$2} /^paqet_kcp_retrans_segs /{t=$2} /^paqet_kcp_out_segs /{o=$2} END{printf "recoveries=%s streams_killed=%s retrans=%s out=%s", r+0,k+0,t+0,o+0}')
  echo "$1 goroutines=$n fds=$(ls /proc/$(pgrep -f 'run -c /run/lab/cli.yaml' | head -1)/fd | wc -l) $m" | tee -a $OUT/counts.txt
}
$L up >/dev/null 2>&1 || { echo up failed; exit 1; }
: > $OUT/counts.txt
fetch() { ip netns exec cli /opt/bin/labtool fetch -dir down -conns ${1:-64} -size ${2:-131072} -repeat 1 >/dev/null 2>&1; }
sleep 15; fetch 8 65536; sleep 20; snap base
for c in $(seq 1 $CYCLES); do
  fetch 64 131072                                                # many short streams, closed normally
  # interruption (transport down 20 s) with streams in flight -> session replacement
  ( fetch 16 4194304 & ) ; sleep 3
  RTT_MS=93 $L netem 93 100 >/dev/null 2>&1; sleep 20; RTT_MS=93 $L netem 93 0.2 >/dev/null 2>&1
  sleep 25                                                       # recovery
  # link flap x3
  for i in 1 2 3; do ip -n cli link set c0 down; sleep 2; ip -n cli link set c0 up; sleep 3; done
  # server restart
  pkill -f "[p]aqet-rc run -c /run/lab/srv.yaml"; sleep 2; ip netns exec srv taskset -c ${CPUS_SRV:-2} $BIN run -c /run/lab/srv.yaml >/run/lab/srv.log 2>&1 &
  sleep 35
  sleep ${IDLE:-40}                                              # idle
  if [ $((c % 3)) = 0 ]; then snap c$c; fi
done
sleep 60; snap final
for l in c3 c6 c9 c12 final; do [ -f $OUT/$l.pb.gz ] && ( cd /tmp && go tool pprof -top -nodecount=8 -base $OUT/base.pb.gz $OUT/$l.pb.gz 2>/dev/null | head -14 > $OUT/diff-$l.txt ); done
$L down
