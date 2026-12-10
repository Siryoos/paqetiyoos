#!/usr/bin/env bash
# Run INSIDE a dedicated lab container pinned to cores that are NOT used by the soak (see exits-e2e-host.sh).
set -uo pipefail
export BIN=/opt/bin/paqet-x CPUS_SRV=${CPUS_SRV:-2} CPUS_CLI=${CPUS_CLI:-3} CPUS_TOOL=${CPUS_TOOL:-4,5} RTT_MS=${RTT_MS:-20} LOG=info BLOCK=aes-128-gcm
export OUT=/results
EX='exits: [{tag: gb2, label: "UK 2", country: GB, kind: socks5, socks: "127.0.0.1:28321"}, {tag: gb3, label: "UK 3", country: GB, kind: socks5, socks: "127.0.0.1:28322"}, {tag: de, label: "Germany Direct", country: DE, kind: direct}]'
W=/run/lab
srvtop() { echo "$EX"$'\n'"egress: {deny_private: false, deny_cidrs: [\"127.0.0.0/8\"], max_streams: $1}"; }
start_stack() { # $1 egress-yaml (SRV_TOP)
  SRV_TOP="$1" CLI_TOP='control: {socket: "/run/lab/ctl.sock"}' CONNECT_ACK=1 /opt/lab.sh up || return 1
  pkill -f "[p]aqet-x run -c /run/lab/cli.yaml"; sleep 0.5
  sed -i 's|socks5: \[{listen: "127.0.0.1:1080"}\]|socks5: [{listen: "127.0.0.1:1080", exit_override: true}]|' $W/cli.yaml
  ip netns exec cli taskset -c $CPUS_CLI $BIN run -c $W/cli.yaml >$W/cli.log 2>&1 &
  for i in $(seq 1 50); do [ -S /run/lab/ctl.sock ] && ip netns exec cli bash -c 'exec 3<>/dev/tcp/127.0.0.1/1080' 2>/dev/null && break; sleep 0.2; done
  ip addr show >/dev/null; ip -n srv addr add 10.9.0.3/24 dev s0 2>/dev/null; ip -n srv addr add 10.9.0.4/24 dev s0 2>/dev/null
  pkill -f "[e]xits_e2e.py exitsrv"; ip netns exec srv taskset -c $CPUS_TOOL python3 /opt/exits_e2e.py exitsrv >$W/exitsrv.log 2>&1 &
  sleep 1.5
}
rc=0
start_stack "$(srvtop 100)"
ip netns exec cli python3 /opt/exits_e2e.py test main || rc=1
# server restart recovery, exit retained
pkill -x paqet-x -f "role" 2>/dev/null; pkill -f "[p]aqet-x run -c /run/lab/srv.yaml"; sleep 1
ip netns exec srv taskset -c $CPUS_SRV $BIN run -c $W/srv.yaml >$W/srv.log 2>&1 & sleep 12
ip netns exec cli python3 /opt/exits_e2e.py test recover || rc=1
start_stack "$(srvtop 8)"
ip netns exec cli python3 /opt/exits_e2e.py test cap || rc=1
sed -i 's/deny_private: false/deny_private: true/' $W/srv.yaml; pkill -f "[p]aqet-x run -c /run/lab/srv.yaml"; sleep 1
ip netns exec srv taskset -c $CPUS_SRV $BIN run -c $W/srv.yaml >$W/srv.log 2>&1 & sleep 12
ip netns exec cli python3 /opt/exits_e2e.py test private || rc=1
ip netns exec srv bash -c 'exec 3<>/dev/tcp/127.0.0.1/9101; printf "GET /metrics HTTP/1.0\r\n\r\n" >&3; cat <&3' 2>/dev/null | grep -E "egress_rejected|exit_streams" | tee /results/exits-e2e-metrics.txt
/opt/lab.sh down; exit $rc
