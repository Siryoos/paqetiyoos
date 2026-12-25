#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2034,SC2154 # conditions are passed single-quoted to eval in yes_if, which reads these variables
# Account and strict-profile acceptance on the real raw-packet (pcap) lab path.
#
# Needs root, network namespaces, tc netem and iptables: run it on a disposable machine prepared by
# setup-runner.sh (this is what .github/workflows/lab-acceptance.yml does) or inside the lab image with
# NET_ADMIN, NET_RAW and SYS_ADMIN.
#
# One JSON line per check goes to $OUT/accounts.jsonl. Status values:
#   PASS   the behaviour was observed, including positive evidence that the right mechanism caused it
#   FAIL   anything else, including "the client never started" and unreadable output
#   XFAIL  the exact symptom of a defect listed in KNOWN_DEFECTS was observed; does not fail the run
#   XPASS  a listed defect no longer shows; fails the run, so that the marker is removed
# The exit status is non-zero on any FAIL or XPASS. No credential value is ever written to the output.
set -uo pipefail
D=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lab/cpus.sh
. "$D/cpus.sh"
BIN=${BIN:-/opt/bin/paqet-new}
LABTOOL=${LABTOOL:-/opt/bin/labtool}
OUT=${OUT:-/results/accounts}
# Defects from docs/production/PRODUCTION-MISSION.md that may show without failing the run. Empty since dev/core fixed
# D1 (bandwidth limit applied per connection) and D2 (allowed_exits ignored on the untagged path);
# KNOWN_DEFECTS="D1 D2" describes older binaries.
KNOWN_DEFECTS=${KNOWN_DEFECTS-}
RTT_MS=${RTT_MS:-20} LOSS=${LOSS:-0} RATE_MBPS=${RATE_MBPS:-50}

W=/run/lab; K=$W/keys
CMAC=02:00:00:00:00:01; SMAC=02:00:00:00:00:02
mkdir -p "$OUT" "$K"; chmod 700 "$K"
rm -f "$OUT"/*.log "$W"/*.log
: > "$OUT/accounts.jsonl"

for n in a b c d e wrong kcp; do openssl rand -hex 32 > "$K/$n.token"; done
chmod 600 "$K"/*

FAIL=0 SRV_PID="" CLI_PID="" SERVE_PID="" SEQ=0

# ------------------------------------------------------------------ results
res() { python3 -c 'import sys,json,time; print(json.dumps({"scenario":sys.argv[1],"status":sys.argv[2],"detail":sys.argv[3],"t":int(time.time())}))' "$@" | tee -a "$OUT/accounts.jsonl"; }
check() { # name ok(0|1) detail
  if [ "$2" = 1 ]; then res "$1" PASS "$3"; else res "$1" FAIL "$3"; FAIL=$((FAIL + 1)); fi
}
check_defect() { # name defect ok(0|1) symptom(0|1) detail
  case " $KNOWN_DEFECTS " in *" $2 "*) ;; *) check "$1" "$3" "$5"; return ;; esac
  if [ "$3" = 1 ]; then res "$1" XPASS "$2 is listed as known but did not show; remove it from KNOWN_DEFECTS. $5"; FAIL=$((FAIL + 1))
  elif [ "$4" = 1 ]; then res "$1" XFAIL "$2: $5"
  else res "$1" FAIL "not the known symptom of $2: $5"; FAIL=$((FAIL + 1)); fi
}
yes_if() { if "$@"; then echo 1; else echo 0; fi; }
num_gt() { python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) > float(sys.argv[2]) else 1)' "$1" "$2" 2>/dev/null; } # false on MISSING/ERR
jq_ok() { python3 -c 'import sys,json; d=json.loads(sys.argv[1]); sys.exit(0 if eval(sys.argv[2], {}, d) else 1)' "$1" "$2" 2>/dev/null; } # false on unparseable output

# ------------------------------------------------------------------ probes
cat > "$W/probe.py" <<'PY'
import sys, urllib.request, urllib.error
port, mode, arg = sys.argv[1:4]
try:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{'/metrics' if mode == 'metric' else arg}", timeout=5) as r:
        code, body = r.status, r.read().decode()
except urllib.error.HTTPError as e: code, body = e.code, ""
except Exception as e: print(f"ERR:{type(e).__name__}"); sys.exit(2)
if mode == "code": print(code)
elif mode == "body": print(body)
else:
    v = [float(l.rsplit(" ", 1)[1]) for l in body.splitlines() if l and l[0] != "#" and l.split("{")[0].split(" ")[0] == arg]
    print(f"{sum(v):g}" if v else "MISSING")
PY
http() { ip netns exec "$1" python3 "$W/probe.py" "$2" "$3" "$4"; }
smetric() { http srv 9101 metric "$1"; }
cmetric() { http cli 9100 metric "$1"; }

# ------------------------------------------------------------------ processes: tracked by PID, never by name
alive() { [ -n "$1" ] && kill -0 "$1" 2>/dev/null; }
stop() { # pid: returns only when the process is gone, so nothing can answer in place of its successor
  [ -n "$1" ] || return 0
  kill "$1" 2>/dev/null
  for _ in $(seq 1 75); do alive "$1" || break; sleep 0.2; done
  if alive "$1"; then echo "pid $1 ignored SIGTERM for 15 s, killing"; kill -9 "$1" 2>/dev/null; fi
  wait "$1" 2>/dev/null
}
stop_client() { stop "$CLI_PID"; CLI_PID=""; }
stop_server() { stop "$SRV_PID"; SRV_PID=""; }
cleanup() {
  stop_client; stop_server; stop "$SERVE_PID"
  cp "$W"/*.log "$OUT"/ 2>/dev/null
  ip netns del cli 2>/dev/null; ip netns del srv 2>/dev/null
  rm -rf "$K"
}
trap cleanup EXIT

setup_netns() {
  local d=$((RTT_MS / 2)) n
  ip netns del cli 2>/dev/null; ip netns del srv 2>/dev/null
  set -e
  ip netns add cli; ip netns add srv
  ip link add c0 type veth peer name s0
  ip link set c0 netns cli; ip link set s0 netns srv
  ip -n cli link set c0 address $CMAC; ip -n srv link set s0 address $SMAC
  ip -n cli addr add 10.9.0.1/24 dev c0; ip -n srv addr add 10.9.0.2/24 dev s0
  for n in cli srv; do ip -n $n link set lo up; done
  ip -n cli link set c0 up; ip -n srv link set s0 up
  ip netns exec cli ethtool -K c0 tso off gso off gro off >/dev/null
  ip netns exec srv ethtool -K s0 tso off gso off gro off >/dev/null
  ip netns exec srv iptables -t raw -A PREROUTING -p tcp --dport 9999 -j NOTRACK
  ip netns exec srv iptables -t raw -A OUTPUT -p tcp --sport 9999 -j NOTRACK
  ip netns exec srv iptables -t mangle -A OUTPUT -p tcp --sport 9999 --tcp-flags RST RST -j DROP
  ip netns exec cli iptables -t mangle -A OUTPUT -p tcp --dport 9999 --tcp-flags RST RST -j DROP
  ip netns exec cli tc qdisc replace dev c0 root netem delay ${d}ms loss "${LOSS}%" limit 3000 rate "${RATE_MBPS}mbit"
  ip netns exec srv tc qdisc replace dev s0 root netem delay ${d}ms loss "${LOSS}%" limit 3000 rate "${RATE_MBPS}mbit"
  set +e
  ip netns exec srv taskset -c "$CPUS_TOOL" "$LABTOOL" serve -listen 10.9.0.2:7000 >"$W/labtool-serve.log" 2>&1 &
  SERVE_PID=$!
}

# The strict profile will require TLS once the product supports it; use it as soon as the binary knows the option.
TLS_SRV="" TLS_CLI="" TLS=no
if grep -qa server_spki_sha256 "$BIN"; then
  TLS=yes
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=lab -keyout "$K/node.key" -out "$K/node.crt" 2>/dev/null
  spki=$(openssl x509 -in "$K/node.crt" -pubkey -noout | openssl pkey -pubin -outform der | sha256sum | cut -d' ' -f1)
  TLS_SRV=$'  tls:\n    enabled: true\n    cert_file: '"$K/node.crt"$'\n    key_file: '"$K/node.key"
  TLS_CLI=$'  tls:\n    enabled: true\n    server_spki_sha256: ["'"$spki"'"]'
fi

start_server() { # accounts.list YAML, or "runtime" for state_dir plus the node API; (re)starts the server and waits until THIS process is ready
  stop_server
  local accounts=$'  list:\n'"$1" api=""
  if [ "$1" = runtime ]; then accounts="  state_dir: $W/state"; api="node_api: {listen: \"unix:$W/node.sock\"}"; fi
  SEQ=$((SEQ + 1)); SRV_LOG=$W/srv-$SEQ.log
  cat > "$W/srv.yaml" <<YAML
role: server
log: {level: info}
listen: {addr: ":9999"}
network:
  interface: s0
  ipv4: {addr: "10.9.0.2:9999", router_mac: "$CMAC"}
transport:
  protocol: kcp
  conn: 1
  kcp: {mode: fast, block: aes-128-gcm, key_file: "$K/kcp.token", replay_guard: true}
$TLS_SRV
security: {strict: true}
accounts:
  enabled: true
  require: true
$accounts
$api
exits:
  - {tag: direct, label: Direct, country: DE, kind: direct}
  - {tag: alt, label: Alt, country: DE, kind: direct}
  - {tag: grp, label: Group, country: DE, kind: auto, members: [direct]}
egress: {deny_private: false, deny_cidrs: ["169.254.169.254/32"], max_streams: 64}
metrics: {listen: "127.0.0.1:9101", pprof: false}
health: {listen: "0.0.0.0:8080"}
YAML
  ip netns exec srv taskset -c "$CPUS_SRV" "$BIN" run -c "$W/srv.yaml" >"$SRV_LOG" 2>&1 &
  SRV_PID=$!
  for _ in $(seq 1 50); do
    alive "$SRV_PID" || break
    [ "$(http srv 8080 code /readyz)" = 200 ] && return 0
    sleep 0.2
  done
  echo "server not ready:"; cat "$SRV_LOG"; return 1
}

client_config() { # file account token-name [exit] [conn] [socks-port metrics-port health-port]
  { cat <<YAML
role: client
log: {level: info}
socks5: [{listen: "127.0.0.1:${6:-1080}"}]
network:
  interface: c0
  ipv4: {addr: "${CLI_ADDR:-10.9.0.1}:0", router_mac: "$SMAC"}
server: {addr: "10.9.0.2:9999"}
transport:
  protocol: kcp
  conn: ${5:-1}
  connect_ack: true
  kcp: {mode: fast, block: aes-128-gcm, key_file: "$K/kcp.token"}
$TLS_CLI
security: {strict: true}
metrics: {listen: "127.0.0.1:${7:-9100}", pprof: false}
health: {listen: "0.0.0.0:${8:-8081}"}
YAML
    [ -z "$2" ] || echo "account: {id: \"$2\", token_file: \"$K/$3.token\"}"
    [ -z "${4:-}" ] || echo "exit: \"$4\""
  } > "$1"
}
start_client() { # account token-name [exit] [conn]: 0 only when this very process serves SOCKS
  stop_client
  SEQ=$((SEQ + 1)); CLI_LOG=$W/cli-$SEQ.log
  client_config "$W/cli.yaml" "$1" "$2" "${3:-}" "${4:-1}"
  ip netns exec cli taskset -c "$CPUS_CLI" "$BIN" run -c "$W/cli.yaml" >"$CLI_LOG" 2>&1 &
  CLI_PID=$!
  for _ in $(seq 1 75); do
    alive "$CLI_PID" || break
    ip netns exec cli bash -c 'exec 3<>/dev/tcp/127.0.0.1/1080' 2>/dev/null && return 0
    sleep 0.2
  done
  echo "client not up:"; cat "$CLI_LOG"; return 1
}
expect_refused() { # check-name PACK-status account token-name
  # Refused means: the server turns the account away, its log names the exact status the server sent, and the
  # server counted one more authentication failure. The client stays up and retries with a slow bounded backoff,
  # so a restored account recovers without a restart; it must never authenticate while refused.
  SEQ=$((SEQ + 1))
  local log=$W/cli-$SEQ-$1.log f0 f1 pid rc=running
  f0=$(smetric paqet_account_auth_failures_total)
  client_config "$W/cli2.yaml" "$3" "$4" "" 1 1083 9104 8084
  ip netns exec cli taskset -c "$CPUS_CLI" "$BIN" run -c "$W/cli2.yaml" >"$log" 2>&1 &
  pid=$!
  local named=0
  for _ in $(seq 1 100); do
    grep -q "status $2[^0-9]" "$log" && { named=1; break; }
    alive "$pid" || break
    sleep 0.2
  done
  if alive "$pid"; then rc=running; else wait "$pid"; rc="exit:$?"; fi
  f1=$(smetric paqet_account_auth_failures_total)
  stop "$pid"
  check "$1" "$(yes_if eval '[ "$rc" = running ] && [ $named = 1 ] && num_gt "$f1" "$f0"')" "state=$rc status$2_in_log=$named auth_failures $f0 -> $f1"
}
fetch() { ip netns exec cli timeout 120 taskset -c "$CPUS_TOOL" "$LABTOOL" fetch -socks "127.0.0.1:${SOCKS:-1080}" -target 10.9.0.2:7000 "$@" 2>/dev/null | tail -1; }
expect_transfer() { # check-name conns fetch-args...
  local name=$1 n=$2 r; shift 2
  r=$(fetch -conns "$n" -repeat 1 "$@")
  check "$name" "$(yes_if jq_ok "$r" "ok == $n and fail == 0 and checksum_mismatch == 0")" "$r"
}

# ================================================================== scenarios
setup_netns
"$BIN" version | tee "$OUT/version.txt"; sha256sum "$BIN" | cut -d' ' -f1 | tee -a "$OUT/version.txt"
res environment INFO "kernel=$(uname -r) cpus=$(nproc) rtt_ms=$RTT_MS loss_pct=$LOSS rate_mbps=$RATE_MBPS tls=$TLS known_defects=$KNOWN_DEFECTS"

BASE_ACCOUNTS="    - {id: acct-a, token_file: $K/a.token, max_streams: 16, max_sessions: 4, allowed_exits: [direct]}
    - {id: acct-b, token_file: $K/b.token, disabled: true}
    - {id: acct-c, token_file: $K/c.token, expires_at: \"2020-01-01T00:00:00Z\"}
    - {id: acct-d, token_file: $K/d.token, allowed_exits: [grp]}"
if ! start_server "$BASE_ACCOUNTS"; then check server_start_strict 0 "server failed to start under the strict profile"; exit 1; fi
check server_start_strict 1 "strict profile with key_file and accounts started, tls=$TLS"
v=$(http srv 8080 code /livez); check health_livez "$(yes_if [ "$v" = 200 ])" "GET /livez -> $v"

# ---- valid account
if start_client acct-a a; then
  expect_transfer auth_success_download 2 -dir down -size 524288
  expect_transfer auth_success_upload 2 -dir up -size 524288
  v=$(http cli 8081 code /readyz); check client_readyz "$(yes_if [ "$v" = 200 ])" "GET /readyz -> $v"
  v=$(cmetric paqet_client_ready); check client_metric_ready "$(yes_if [ "$v" = 1 ])" "paqet_client_ready=$v"
  v=$(smetric paqet_server_ready); check server_metric_ready "$(yes_if [ "$v" = 1 ])" "paqet_server_ready=$v"
  v=$(smetric paqet_account_auth_success_total); check metric_auth_success "$(yes_if num_gt "$v" 0)" "paqet_account_auth_success_total=$v"
  v=$(smetric paqet_accounts_active_sessions); check metric_active_sessions "$(yes_if [ "$v" = 1 ])" "paqet_accounts_active_sessions=$v"
  # the tunnel must really use raw packets: traffic on the wire, but no kernel TCP socket on the tunnel port
  k=$(ip netns exec srv ss -Htan | grep -c ':9999 '); p=$(ip netns exec srv cat /sys/class/net/s0/statistics/rx_packets)
  check raw_packet_path "$(yes_if eval '[ "$k" = 0 ] && [ "$p" -gt 500 ]')" "kernel sockets on :9999=$k, frames received=$p"
else
  check auth_success_download 0 "client did not start"
fi

# ---- refused at authentication; the valid client above stays connected throughout
expect_refused wrong_token_refused 5 acct-a wrong
expect_refused unknown_account_refused 5 acct-nobody a
expect_refused disabled_account_refused 6 acct-b b
expect_refused expired_account_refused 7 acct-c c
expect_transfer valid_client_unaffected_by_refusals 1 -dir down -size 262144
stop_client

# ---- refused per stream: the client itself must be up, the transfers must fail, the server must have counted it
expect_streams_refused() { # check-name detail-prefix [client log pattern]
  local r0 r1 r seen=1 why=""
  r0=$(smetric paqet_account_streams_rejected_total)
  r=$(fetch -dir down -size 65536 -conns 2 -repeat 1 -timeout 20s)
  r1=$(smetric paqet_account_streams_rejected_total)
  if [ -n "${3:-}" ]; then grep -q "$3" "$CLI_LOG" || seen=0; why="; refusal reason in client log=$seen"; fi
  EV_OK=$(yes_if eval 'jq_ok "$r" "ok == 0 and bytes == 0 and fail == 2" && num_gt "$r1" "$r0" && [ $seen = 1 ]')
  EV_SYMPTOM=$(yes_if eval 'jq_ok "$r" "ok == 2 and fail == 0" && [ "$r1" = "$r0" ]')
  EV_DETAIL="$2; streams_rejected $r0 -> $r1$why; $r"
}
if start_client "" ""; then
  expect_streams_refused require_auth "client without account"
  check require_auth_blocks_anonymous "$EV_OK" "$EV_DETAIL"
else check require_auth_blocks_anonymous 0 "client did not start, nothing was proven"; fi

if start_client acct-d d grp; then expect_transfer allowed_exit_group_works 1 -dir down -size 262144 # control: acct-d can use its own exit
else check allowed_exit_group_works 0 "client did not start"; fi
if start_client acct-a a alt; then
  expect_streams_refused x "acct-a may use only direct, asked for alt" "status 3[^0-9]"
  check allowed_exits_denied "$EV_OK" "$EV_DETAIL"
else check allowed_exits_denied 0 "client did not start, nothing was proven"; fi
if start_client acct-a a direct; then expect_transfer allowed_exit_direct_works 1 -dir down -size 262144
else check allowed_exit_direct_works 0 "client did not start"; fi
if start_client acct-d d; then # no exit tag means direct egress, which needs an exit of kind direct in the list (NODE-API.md section 5)
  expect_streams_refused x "acct-d may use only the auto group, sent no exit tag"
  check_defect allowed_exits_default_path D2 "$EV_OK" "$EV_SYMPTOM" "$EV_DETAIL"
else check allowed_exits_default_path 0 "client did not start, nothing was proven"; fi

# ---- max_streams
if start_server "    - {id: acct-d, token_file: $K/d.token, max_streams: 1, max_sessions: 4}" && start_client acct-d d; then
  r0=$(smetric paqet_account_streams_rejected_total)
  r=$(fetch -dir down -size 4194304 -conns 4 -repeat 1)
  r1=$(smetric paqet_account_streams_rejected_total)
  check max_streams_enforced "$(yes_if eval 'jq_ok "$r" "ok == 1 and fail == 3" && num_gt "$r1" "$r0"')" "limit 1, 4 parallel; streams_rejected $r0 -> $r1; $r"
  expect_transfer max_streams_slot_released 1 -dir down -size 262144
else check max_streams_enforced 0 "server or client did not start"; fi

# ---- max_sessions
if start_server "    - {id: acct-e, token_file: $K/e.token, max_sessions: 1}" && start_client acct-e e; then
  first=$CLI_PID
  expect_refused max_sessions_refuses_second 4 acct-e e
  check first_session_survives "$(yes_if alive "$first")" "first client process still running"
  expect_transfer first_session_after_limit_ok 1 -dir down -size 262144
  # a released slot must be usable again
  # The server notices a departed client only by keepalive timeout, documented as one to two times smuxktimeout (30 s).
  # The bound below is that documented maximum plus margin; the measured time is in the detail.
  stop_client; t0=$(date +%s); up=0
  while [ $(($(date +%s) - t0)) -lt 75 ]; do start_client acct-e e >/dev/null && { up=1; break; }; sleep 1; done
  r=$(fetch -dir down -size 262144 -conns 1 -repeat 1)
  check session_slot_released "$(yes_if eval '[ $up = 1 ] && jq_ok "$r" "ok == 1 and fail == 0"')" "reconnected after $(($(date +%s) - t0)) s; $r"
else check max_sessions_refuses_second 0 "server or client did not start"; fi

# ---- max_sessions equal to transport.conn: there is no spare slot, so a client that vanished must be replaced
net_loss() { # percent, both directions
  ip netns exec cli tc qdisc replace dev c0 root netem delay $((RTT_MS / 2))ms loss "$1%" limit 3000 rate "${RATE_MBPS}mbit"
  ip netns exec srv tc qdisc replace dev s0 root netem delay $((RTT_MS / 2))ms loss "$1%" limit 3000 rate "${RATE_MBPS}mbit"
}
reconnect_full() { # check-name what conn: a new client over the silent sessions of the one just killed
  # The session count alone proves nothing: it includes the dead client's. All must have authenticated anew.
  local n=$3 t0 first="" full="" a0 a1 r="" s most=0
  a0=$(smetric paqet_account_auth_success_total)
  kill -9 "$CLI_PID"; wait "$CLI_PID" 2>/dev/null; CLI_PID=""; t0=$(date +%s%N)
  if start_client acct-e e "" "$n"; then
    while [ $((($(date +%s%N) - t0) / 1000000000)) -lt 75 ]; do
      s=$(smetric paqet_accounts_active_sessions); num_gt "$s" "$most" && most=$s
      r=$(fetch -dir down -size 65536 -conns 8 -repeat 1 -timeout 10s); a1=$(smetric paqet_account_auth_success_total)
      if jq_ok "$r" "ok == 8 and fail == 0"; then
        [ -n "$first" ] || first=$((($(date +%s%N) - t0) / 1000000))
        num_gt "$a1" "$((a0 + n - 1))" && { full=$((($(date +%s%N) - t0) / 1000000)); break; }
      fi
      sleep 0.2
    done
  fi
  check "$1" "$(yes_if eval '[ -n "$full" ] && [ "$most" -le "$n" ]')" "$2, conn=$n: traffic after ${first:-never} ms, all sessions after ${full:-never} ms; most sessions seen $most"
}
for n in 1 4; do
  if start_server "    - {id: acct-e, token_file: $K/e.token, max_sessions: $n}" && start_client acct-e e "" "$n"; then
    ip -n cli addr add 10.9.0.3/24 dev c0
    for i in 1 2 3; do
      reconnect_full "full_limit_kill_conn${n}_$i" "same address" "$n"
      CLI_ADDR=10.9.0.3 reconnect_full "full_limit_new_address_conn${n}_$i" "new address" "$n"
    done
    net_loss 10
    reconnect_full "full_limit_kill_loss10_conn$n" "10 % loss" "$n"
    net_loss "$LOSS"
    stop_client; ip -n cli addr del 10.9.0.3/24 dev c0
  else check "full_limit_kill_conn${n}_1" 0 "server or client did not start"; fi
done
# Two live clients and one slot, for a minute on a lossy link: the first keeps it, the limit holds.
if start_server "    - {id: acct-e, token_file: $K/e.token, max_sessions: 1}" && start_client acct-e e; then
  net_loss 10
  client_config "$W/cli3.yaml" acct-e e "" 1 1081 9102 8082
  ip netns exec cli taskset -c "$CPUS_CLI" "$BIN" run -c "$W/cli3.yaml" >"$W/cli-second.log" 2>&1 &
  other=$!
  most=0; t0=$(date +%s)
  while [ $(($(date +%s) - t0)) -lt 60 ]; do s=$(smetric paqet_accounts_active_sessions); num_gt "$s" "$most" && most=$s; sleep 0.5; done
  v=$(smetric paqet_account_sessions_replaced_total)
  net_loss "$LOSS"
  r=$(fetch -dir down -size 262144 -conns 1 -repeat 1)
  check live_client_not_evicted "$(yes_if eval '[ "$most" = 1 ] && [ "$v" = 0 ] && jq_ok "$r" "ok == 1"')" "60 s at 10 % loss: most sessions $most, replaced $v; first client: $r"
  stop "$other"; stop_client
else check live_client_not_evicted 0 "server or client did not start"; fi

# ---- bandwidth: 800 kbit/s. Up to one second of burst is allowed, hence the 1.15 Mbit/s ceiling over about 10 s or more.
BW="    - {id: acct-e, token_file: $K/e.token, max_streams: 32, max_sessions: 8, bandwidth_kbps: 800}"
shaped='fail == 0 and ok == N and 0.5 <= goodput_mbps <= 1.15'
if start_server "$BW" && start_client acct-e e; then
  l0=$(smetric paqet_account_bandwidth_limited_total)
  r=$(fetch -dir down -size 1048576 -conns 1 -repeat 1)
  l1=$(smetric paqet_account_bandwidth_limited_total)
  check bandwidth_shaped_download "$(yes_if eval 'jq_ok "$r" "${shaped/N/1}" && num_gt "$l1" "$l0"')" "conn=1 limit=0.8 Mbit/s; limited_total $l0 -> $l1; $r"
  r=$(fetch -dir up -size 1048576 -conns 1 -repeat 1)
  check bandwidth_shaped_upload "$(yes_if jq_ok "$r" "${shaped/N/1}")" "conn=1 limit=0.8 Mbit/s; $r"
else check bandwidth_shaped_download 0 "server or client did not start"; fi
# The limit belongs to the account, so more transport connections must not multiply it.
if start_server "$BW" && start_client acct-e e "" 4; then
  s=$(smetric paqet_accounts_active_sessions)
  r=$(fetch -dir down -size 262144 -conns 8 -repeat 1)
  ok=$(yes_if eval '[ "$s" = 4 ] && jq_ok "$r" "${shaped/N/8}"')
  sym=$(yes_if eval '[ "$s" = 4 ] && jq_ok "$r" "fail == 0 and ok == 8 and goodput_mbps > 1.15"')
  check_defect bandwidth_shaped_per_account D1 "$ok" "$sym" "conn=4 sessions=$s limit=0.8 Mbit/s; $r"
else check bandwidth_shaped_per_account 0 "server or client did not start"; fi

# ---- runtime accounts through the node API, on live sessions
api() { curl -sS -m 10 --unix-socket "$W/node.sock" -w '\n%{http_code}' -X "$1" "http://node$2" ${3:+-H 'Content-Type: application/json' -d "$3"}; }
code() { tail -1 <<<"$1"; }
doc() { head -n -1 <<<"$1"; }
put() { # id token-name generation extra-json
  api PUT "/v1/accounts/$1" "{\"generation\":$3,\"token_sha256\":[\"$(tr -d '\n' < "$K/$2.token" | sha256sum | cut -d' ' -f1)\"]${4:+,$4}}"
}
usage_of() { doc "$(api GET /v1/usage)" | jq -r --arg id "$1" '.accounts[] | select(.id == $id) | "\(.up) \(.down)"'; }
if ! grep -qa '/v1/accounts' "$BIN"; then res runtime_accounts SKIP "this binary has no node API"
elif rm -rf "$W/state" && mkdir -m 700 "$W/state" && start_server runtime; then
  x=$(put rt-a a 1); y=$(put rt-b b 1)
  check api_create_accounts "$(yes_if eval '[ "$(code "$x")" = 201 ] && [ "$(code "$y")" = 201 ]')" "PUT rt-a -> $(code "$x"), PUT rt-b -> $(code "$y")"
  if start_client rt-a a; then
    client_config "$W/cli3.yaml" rt-b b "" 1 1081 9102 8082
    ip netns exec cli taskset -c "$CPUS_CLI" "$BIN" run -c "$W/cli3.yaml" >"$W/cli-rt-b.log" 2>&1 &
    other=$!
    for _ in $(seq 1 75); do ip netns exec cli bash -c 'exec 3<>/dev/tcp/127.0.0.1/1081' 2>/dev/null && break; sleep 0.2; done
    # billable bytes are exact: labtool sends a 9-byte request and gets the payload plus a 32-byte digest
    r=$(fetch -dir down -size 1048576 -conns 1 -repeat 1); sleep 1; u=$(usage_of rt-a)
    check usage_counts_payload_exactly "$(yes_if eval 'jq_ok "$r" "ok == 1" && [ "$u" = "9 1048608" ]')" "reported up/down: $u, expected 9 1048608"
    check usage_is_per_account "$(yes_if [ "$(usage_of rt-b)" = "0 0" ])" "rt-b, idle, reports: $(usage_of rt-b)"
    x=$(put rt-a a 2 '"disabled":true')
    r=$(fetch -dir down -size 65536 -conns 1 -repeat 1 -timeout 20s)
    check disable_cuts_live_session "$(yes_if eval '[ "$(code "$x")" = 200 ] && jq_ok "$(doc "$x")" "status == \"disabled\" and active_sessions == 0" && jq_ok "$r" "ok == 0 and bytes == 0 and fail == 1"')" "PUT disabled -> $(code "$x") $(doc "$x"); then $r"
    r=$(SOCKS=1081 fetch -dir down -size 262144 -conns 1 -repeat 1); v=$(http cli 9102 metric paqet_session_recoveries_total)
    check disable_leaves_others_alone "$(yes_if eval 'jq_ok "$r" "ok == 1 and fail == 0" && [ "$v" = 0 ]')" "rt-b session recoveries=$v; $r"
    stop_client; expect_refused runtime_disabled_refused 6 rt-a a
    x=$(put rt-a a 1); check stale_generation_rejected "$(yes_if [ "$(code "$x")" = 409 ])" "older generation -> $(code "$x")"
    # quota: the transfer must be cut, later sessions refused, and the overshoot bounded by what was in flight
    put rt-c c 1 '"quota_total_bytes":1048576' >/dev/null
    if start_client rt-c c; then
      r=$(fetch -dir down -size 16777216 -conns 1 -repeat 1 -timeout 30s); sleep 1; u=$(usage_of rt-c)
      check quota_cuts_transfer "$(yes_if eval 'jq_ok "$r" "ok == 0 and fail == 1" && num_gt "${u#* }" 1000000 && num_gt 6291456 "${u#* }"')" "quota 1048576, reported up/down: $u; $r"
      stop_client; expect_refused quota_refused 8 rt-c c
    else check quota_cuts_transfer 0 "client did not start"; fi
    # a crash may lose unserved usage, never go back below what was served, and never lift a suspension
    b0=$(usage_of rt-b); e0=$(doc "$(api GET /v1/usage)" | jq -r .epoch)
    kill -9 "$SRV_PID"; start_server runtime
    b1=$(usage_of rt-b); e1=$(doc "$(api GET /v1/usage)" | jq -r .epoch)
    check usage_survives_crash "$(yes_if eval '[ -n "$e0" ] && [ "$e0" = "$e1" ] && num_gt "${b0#* }" 262143 && num_gt "$((${b1#* } + 1))" "${b0#* }"')" "before kill -9: $b0, after: $b1, same epoch: $(yes_if [ "$e0" = "$e1" ])"
    expect_refused suspension_survives_crash 6 rt-a a
    t0=$(date +%s); r=""
    while [ $(($(date +%s) - t0)) -lt 90 ]; do r=$(SOCKS=1081 fetch -dir down -size 262144 -conns 1 -repeat 1 -timeout 10s); jq_ok "$r" "ok == 1" && break; sleep 1; done
    check client_recovers_after_server_crash "$(yes_if jq_ok "$r" "ok == 1")" "rt-b working $(($(date +%s) - t0)) s after the restart; $r"
    stop "$other"
    # a lowered limit on live sessions: the newest are closed, the first client stays whole
    put rt-l d 1 '"max_sessions":4' >/dev/null
    if start_client rt-l d "" 2; then
      client_config "$W/cli3.yaml" rt-l d "" 2 1081 9102 8082
      ip netns exec cli taskset -c "$CPUS_CLI" "$BIN" run -c "$W/cli3.yaml" >"$W/cli-rt-l.log" 2>&1 &
      other=$!
      n=0; for _ in $(seq 1 75); do n=$(doc "$(api GET /v1/accounts/rt-l)" | jq -r .active_sessions); [ "$n" = 4 ] && break; sleep 0.2; done
      x=$(put rt-l d 2 '"max_sessions":2')
      m=$(doc "$x" | jq -r .active_sessions)
      r=$(fetch -dir down -size 262144 -conns 4 -repeat 1 -timeout 20s)
      # there is no close signal: the other client notices by silence, then asks again and is refused
      refused=0; for _ in $(seq 1 200); do refused=$(grep -c "status 4[^0-9]" "$W/cli-rt-l.log"); [ "$refused" -gt 0 ] && break; sleep 0.2; done
      check lowered_limit_closes_live_sessions "$(yes_if eval '[ "$n" = 4 ] && [ "$(code "$x")" = 200 ] && [ "$m" = 2 ] && [ "$refused" -gt 0 ] && jq_ok "$r" "ok == 4 and fail == 0"')" "sessions $n -> $m, second client refusals=$refused, first client: $r"
      stop_client; stop "$other"
    else check lowered_limit_closes_live_sessions 0 "client did not start"; fi
  else check disable_cuts_live_session 0 "client did not start"; fi
  start_server "$BASE_ACCOUNTS" # the metrics check below reads a server with configured accounts
else check runtime_accounts 0 "server with state_dir and node_api did not start"; fi

# ---- metrics contract
start_client acct-a a >/dev/null; body=$(http srv 9101 body /metrics)
missing=""
for m in paqet_server_ready paqet_accounts_configured paqet_accounts_active_sessions paqet_account_auth_success_total \
  paqet_account_auth_failures_total paqet_account_streams_rejected_total paqet_account_bandwidth_limited_total; do
  grep -qE "^$m(\{| )" <<<"$body" || missing="$missing $m"
done
check metrics_contract "$(yes_if [ -z "$missing" ])" "missing:${missing:- none}"

# ---- secrets: no token or key in any log or metric. The control proves that the logs hold the events in question.
stop_client; stop_server
ctl=$(cat "$W"/srv-*.log | grep -c "acct-a")
leaks=0; for f in "$K"/*.token; do n=$(cat "$W"/*.log "$OUT/accounts.jsonl" <(echo "$body") | grep -cFf "$f"); leaks=$((leaks + n)); done
check no_secret_in_output "$(yes_if eval '[ "$leaks" = 0 ] && [ "$ctl" -gt 0 ]')" "secrets found=$leaks, log lines naming acct-a=$ctl"

echo "FAILURES=$FAIL"
[ "$FAIL" -eq 0 ]
