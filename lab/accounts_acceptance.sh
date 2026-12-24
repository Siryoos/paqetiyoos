#!/usr/bin/env bash
# Account/strict-profile acceptance on the real raw-packet (pcap) lab path.
# Run INSIDE the lab image with NET_ADMIN/NET_RAW/SYS_ADMIN, e.g.:
#   docker run --rm --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN \
#     --security-opt apparmor=unconfined -v results:/results paqet-lab:<tag> \
#     bash /opt/accounts_acceptance.sh
# Writes one JSON line per check to $OUT/accounts.jsonl and exits non-zero on
# any failed assertion. No credential value is ever written to the output.
set -uo pipefail
export BIN=${BIN:-/opt/bin/paqet-new}
export OUT=${OUT:-/results/accounts}
mkdir -p "$OUT"
: > "$OUT/accounts.jsonl"
rm -f "$OUT"/cli*.log "$OUT"/srv.log 2>/dev/null || true
W=/run/lab
mkdir -p "$W/keys"
CMAC=02:00:00:00:00:01; SMAC=02:00:00:00:00:02
RTT_MS=${RTT_MS:-20} JITTER_MS=${JITTER_MS:-0} LOSS=${LOSS:-0} RATE_UP=${RATE_UP:-50} RATE_DOWN=${RATE_DOWN:-50}
KEY_FILE=$W/keys/kcp.key
KCP_KEY="$(python3 -c 'print("k"*48)')"
printf '%s\n' "$KCP_KEY" > "$KEY_FILE"; chmod 600 "$KEY_FILE"
TOKEN_A="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
TOKEN_B="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
TOKEN_C="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
TOKEN_D="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
TOKEN_E="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
WRONG="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
for id in a b c d e; do :; done
printf '%s' "$TOKEN_A" > "$W/keys/a.token"
printf '%s' "$TOKEN_B" > "$W/keys/b.token"
printf '%s' "$TOKEN_C" > "$W/keys/c.token"
printf '%s' "$TOKEN_D" > "$W/keys/d.token"
printf '%s' "$TOKEN_E" > "$W/keys/e.token"
printf '%s' "$WRONG" > "$W/keys/wrong.token"
printf '%s' "$WRONG" > "$W/keys/limited.token"
chmod 600 "$W"/keys/*.token

cat > "$W/probe.py" <<'PY'
import sys, http.client
port, mode, arg = sys.argv[1], sys.argv[2], sys.argv[3]
path = "/metrics" if mode == "metric" else arg
try:
    c = http.client.HTTPConnection("127.0.0.1", int(port), timeout=5)
    c.request("GET", path)
    r = c.getresponse()
    code = r.status
    body = r.read().decode()
    c.close()
except Exception as e:
    print(f"ERR {e}"); sys.exit(2)
if mode == "code":
    print(code)
elif mode == "metric":
    total, found = 0.0, False
    for line in body.splitlines():
        if not line or line.startswith("#"): continue
        name, _, val = line.partition(" ")
        if name.split("{", 1)[0] == arg:
            try: total += float(val.strip()); found = True
            except ValueError: pass
    print(f"{total:g}" if found else "MISSING")
else:
    print(body)
PY

http() { local ns=$1 port=$2 mode=$3 arg=$4; ip netns exec "$ns" python3 "$W/probe.py" "$port" "$mode" "$arg"; }
metric() { http "$1" "$2" metric "$3"; }

res() { # scenario status detail
  python3 - "$1" "$2" "$3" <<'PY' | tee -a "$OUT/accounts.jsonl"
import sys, json, time
scenario, status, detail = sys.argv[1:]
print(json.dumps({"scenario": scenario, "status": status, "detail": detail, "t": int(time.time())}))
PY
}
FAIL=0
check() { # name condition-detail status 0/1
  local name=$1 ok=$2 detail=$3
  if [ "$ok" = "1" ]; then res "$name" PASS "$detail"; else res "$name" FAIL "$detail"; FAIL=$((FAIL+1)); fi
}
cleanup() {
  cp "$W"/cli*.log "$W"/srv.log "$OUT"/ 2>/dev/null || true
  pkill -f "[p]aqet-new run -c $W/" 2>/dev/null || true
  pkill -f "[l]abtool serve -listen 10.9.0.2:7000" 2>/dev/null || true
  /opt/lab.sh down >/dev/null 2>&1 || true
}
trap cleanup EXIT

setup_netns() {
  cleanup; sleep 0.3
  ip netns add cli; ip netns add srv
  ip link add c0 type veth peer name s0
  ip link set c0 netns cli; ip link set s0 netns srv
  ip -n cli link set c0 address $CMAC; ip -n srv link set s0 address $SMAC
  ip -n cli addr add 10.9.0.1/24 dev c0; ip -n srv addr add 10.9.0.2/24 dev s0
  for n in cli srv; do ip -n $n link set lo up; done
  ip -n cli link set c0 up; ip -n srv link set s0 up
  ip netns exec cli ethtool -K c0 tso off gso off gro off >/dev/null 2>&1 || true
  ip netns exec srv ethtool -K s0 tso off gso off gro off >/dev/null 2>&1 || true
  ip netns exec srv iptables -t raw -A PREROUTING -p tcp --dport 9999 -j NOTRACK
  ip netns exec srv iptables -t raw -A OUTPUT -p tcp --sport 9999 -j NOTRACK
  ip netns exec srv iptables -t mangle -A OUTPUT -p tcp --sport 9999 --tcp-flags RST RST -j DROP
  ip netns exec cli iptables -t mangle -A OUTPUT -p tcp --dport 9999 --tcp-flags RST RST -j DROP
  local rate_u="" rate_d="" j=""
  [ "$RATE_UP" != 0 ] && rate_u="rate ${RATE_UP}mbit"
  [ "$RATE_DOWN" != 0 ] && rate_d="rate ${RATE_DOWN}mbit"
  [ "$JITTER_MS" != 0 ] && j="${JITTER_MS}ms distribution normal"
  local d=$((RTT_MS / 2))
  ip netns exec cli tc qdisc replace dev c0 root netem delay ${d}ms $j loss ${LOSS}% limit 3000 $rate_u
  ip netns exec srv tc qdisc replace dev s0 root netem delay ${d}ms $j loss ${LOSS}% limit 3000 $rate_d
  ip netns exec srv taskset -c 12,13 /opt/bin/labtool serve -listen 10.9.0.2:7000 >"$W/labtool-serve.log" 2>&1 &
}

write_server() { # accounts-yaml (lines indented 8 spaces)
  pkill -f "[p]aqet-new run -c $W/srv.yaml" 2>/dev/null || true
  sleep 0.4
  cat > "$W/srv.yaml" <<YAML
role: server
log:
  level: info
listen:
  addr: ":9999"
network:
  interface: s0
  ipv4:
    addr: "10.9.0.2:9999"
    router_mac: "$CMAC"
transport:
  protocol: kcp
  conn: 1
  kcp:
    mode: fast
    block: aes-128-gcm
    key_file: "$KEY_FILE"
    replay_guard: true
security:
  strict: true
accounts:
  enabled: true
  require: true
  list:
$1
exits:
  - tag: direct
    label: "Direct"
    country: "DE"
    kind: direct
  - tag: alt
    label: "Alt direct"
    country: "DE"
    kind: direct
egress:
  deny_private: false
  deny_cidrs: ["169.254.169.254/32"]
  max_streams: 64
metrics:
  listen: "127.0.0.1:9101"
  pprof: false
health:
  listen: "0.0.0.0:8080"
YAML
  ip netns exec srv taskset -c 12,13 $BIN run -c "$W/srv.yaml" >"$W/srv.log" 2>&1 &
  for i in $(seq 1 50); do
    [ "$(http srv 8080 code /readyz)" = "200" ] && return 0
    sleep 0.2
  done
  echo "server not ready; readyz=$(http srv 8080 code /readyz); health=$(http srv 8080 body /livez); listeners=$(ip netns exec srv ss -ltn 2>&1 | tr '\n' ' ')"; cat "$W/srv.log"; return 1
}

write_client() { # account-id or "" : token-file [exit-tag] [socks-port] [conn]
  local id=$1 tok=$2 exit=${3:-} socks=${4:-1080} conn=${5:-1}
  cat > "$W/cli.yaml" <<YAML
role: client
log:
  level: info
socks5:
  - listen: "127.0.0.1:$socks"
network:
  interface: c0
  ipv4:
    addr: "10.9.0.1:0"
    router_mac: "$SMAC"
server:
  addr: "10.9.0.2:9999"
transport:
  protocol: kcp
  conn: $conn
  connect_ack: true
  kcp:
    mode: fast
    block: aes-128-gcm
    key_file: "$KEY_FILE"
security:
  strict: true
YAML
  if [ -n "$id" ]; then cat >> "$W/cli.yaml" <<YAML
account:
  id: "$id"
  token_file: "$tok"
YAML
  fi
  [ -n "$exit" ] && echo "exit: \"$exit\"" >> "$W/cli.yaml"
  cat >> "$W/cli.yaml" <<YAML
metrics:
  listen: "127.0.0.1:9100"
  pprof: false
health:
  listen: "0.0.0.0:8081"
YAML
}

start_client_bg() { # socks-port
  local socks=${1:-1080}
  ip netns exec cli taskset -c 14,15 $BIN run -c "$W/cli.yaml" >"$W/cli.log" 2>&1 &
  for i in $(seq 1 50); do
    ip netns exec cli bash -c "exec 3<>/dev/tcp/127.0.0.1/$socks" 2>/dev/null && return 0
    sleep 0.2
  done
  return 1
}

run_client_expect_fail() { # label
  ip netns exec cli taskset -c 14,15 timeout 10 $BIN run -c "$W/cli.yaml" >"$W/cli-$1.log" 2>&1
  local rc=$?
  [ $rc -ne 0 ]
}

fetch() { # socks-port args...
  local socks=$1; shift
  ip netns exec cli taskset -c 16-19 /opt/bin/labtool fetch -socks 127.0.0.1:$socks -target 10.9.0.2:7000 "$@"
}
fetch_timeout() { # secs socks-port args...
  local secs=$1 socks=$2; shift 2
  ip netns exec cli timeout "$secs" taskset -c 16-19 /opt/bin/labtool fetch -socks 127.0.0.1:$socks -target 10.9.0.2:7000 "$@"
}

BASE_ACCOUNTS='        - id: "acct-a"
          token_file: "/run/lab/keys/a.token"
          max_streams: 16
          max_sessions: 4
          allowed_exits: ["direct"]
        - id: "acct-b"
          token_file: "/run/lab/keys/b.token"
          disabled: true
        - id: "acct-c"
          token_file: "/run/lab/keys/c.token"
          expires_at: "2020-01-01T00:00:00Z"'

# ---------------------------------------------------------------- scenarios
export OUT
setup_netns
if ! write_server "$BASE_ACCOUNTS"; then
  check "server_start_strict" 0 "server failed to start under strict profile"
  exit 1
fi
check "server_start_strict" 1 "strict profile with key_file + accounts started"
check "health_livez" "$([ "$(http srv 8080 code /livez)" = "200" ] && echo 1 || echo 0)" "GET /livez -> $(http srv 8080 code /livez)"
check "health_readyz" "$([ "$(http srv 8080 code /readyz)" = "200" ] && echo 1 || echo 0)" "GET /readyz -> $(http srv 8080 code /readyz)"

# 1) valid account auth + transfer + readiness/metrics
write_client acct-a "$W/keys/a.token"
start_client_bg 1080 || true
if ip netns exec cli bash -c 'exec 3<>/dev/tcp/127.0.0.1/1080' 2>/dev/null; then
  r=$(fetch 1080 -dir down -size 524288 -conns 2 -repeat 1)
  ok=$(python3 -c 'import sys,json; d=json.loads(sys.argv[1]); print(1 if d["ok"]==2 and d["fail"]==0 else 0)' "$r")
  check "auth_success_transfer" "$ok" "$r"
  check "client_readyz" "$([ "$(http cli 8081 code /readyz)" = "200" ] && echo 1 || echo 0)" "GET /readyz -> $(http cli 8081 code /readyz)"
  check "client_metric_ready" "$([ "$(metric cli 9100 paqet_client_ready)" = "1" ] && echo 1 || echo 0)" "paqet_client_ready=$(metric cli 9100 paqet_client_ready)"
  check "server_metric_ready" "$([ "$(metric srv 9101 paqet_server_ready)" = "1" ] && echo 1 || echo 0)" "paqet_server_ready=$(metric srv 9101 paqet_server_ready)"
  aok=$(metric srv 9101 paqet_account_auth_success_total)
  check "metric_auth_success" "$([ "${aok%.*}" -ge 1 ] 2>/dev/null && echo 1 || echo 0)" "paqet_account_auth_success_total=$aok"
  check "metric_active_sessions" "$([ "$(metric srv 9101 paqet_accounts_active_sessions)" = "1" ] && echo 1 || echo 0)" "paqet_accounts_active_sessions=$(metric srv 9101 paqet_accounts_active_sessions)"
  leak=$(grep -F -e "$TOKEN_A" -e "$WRONG" "$W"/cli.log "$W"/srv.log 2>/dev/null | wc -l)
  check "no_token_in_logs" "$([ "$leak" = "0" ] && echo 1 || echo 0)" "matches=$leak"
else
  check "auth_success_transfer" 0 "client did not start"; cat "$W/cli.log"
fi
pkill -f "[p]aqet-new run -c $W/cli.yaml" 2>/dev/null || true; sleep 0.5

# 2) wrong token fails closed, no token leak
write_client acct-a "$W/keys/wrong.token"
fail_before=$(metric srv 9101 paqet_account_auth_failures_total)
if run_client_expect_fail wrong-token; then
  fail_after=$(metric srv 9101 paqet_account_auth_failures_total)
  check "wrong_token_fail_closed" 1 "client exited non-zero; auth_failures $fail_before -> $fail_after"
else
  check "wrong_token_fail_closed" 0 "client unexpectedly stayed up"
fi
leak=$(grep -F -e "$WRONG" "$W"/cli-wrong-token.log "$W"/cli.log "$W"/srv.log 2>/dev/null | wc -l)
check "no_wrong_token_in_logs" "$([ "$leak" = "0" ] && echo 1 || echo 0)" "matches=$leak"

# 3) disabled account
write_client acct-b "$W/keys/b.token"
run_client_expect_fail disabled; failed=$?
dis=$(grep -c "status 6\|disabled" "$W/cli-disabled.log" 2>/dev/null || true)
check "disabled_account_refused" "$([ $failed -eq 0 ] && [ "${dis:-0}" -ge 1 ] && echo 1 || echo 0)" "failed=$failed logs-flag-disabled=$dis"

# 4) expired account
write_client acct-c "$W/keys/c.token"
run_client_expect_fail expired; failed=$?
exp=$(grep -c "status 7\|expired" "$W/cli-expired.log" 2>/dev/null || true)
check "expired_account_refused" "$([ $failed -eq 0 ] && [ "${exp:-0}" -ge 1 ] && echo 1 || echo 0)" "failed=$failed logs-flag-expired=$exp"

# 5) unauthenticated client is refused because accounts.require=true
write_client "" ""
start_client_bg 1080 || true
if ip netns exec cli bash -c 'exec 3<>/dev/tcp/127.0.0.1/1080' 2>/dev/null; then
  r=$(fetch_timeout 15 1080 -dir down -size 65536 -conns 1 -repeat 1 2>&1 | tail -1)
  ok=$(python3 -c 'import sys,json
try:
  d=json.loads(sys.argv[1]); print(1 if d.get("fail",0)>0 or d.get("ok",0)==0 else 0)
except Exception: print(1)' "$r")
  check "require_auth_blocks_anonymous" "$ok" "labtool=$r"
else
  check "require_auth_blocks_anonymous" 1 "client exited/refused without account"
fi
pkill -f "[p]aqet-new run -c $W/cli.yaml" 2>/dev/null || true; sleep 0.5

# 6) exit allow-list: acct-a only direct, requesting exit alt is rejected
write_client acct-a "$W/keys/a.token" alt
if start_client_bg 1080; then
  r=$(fetch_timeout 15 1080 -dir down -size 65536 -conns 1 -repeat 1 2>&1 | tail -1)
  ok=$(python3 -c 'import sys,json
try:
  d=json.loads(sys.argv[1]); print(1 if d.get("fail",0)>0 or d.get("ok",0)==0 else 0)
except Exception: print(1)' "$r")
  check "allowed_exits_denied" "$ok" "labtool=$r"
else
  check "allowed_exits_denied" 1 "client failed to start with disallowed exit"
fi
pkill -f "[p]aqet-new run -c $W/cli.yaml" 2>/dev/null || true; sleep 0.5
# direct exit still works
write_client acct-a "$W/keys/a.token" direct
start_client_bg 1080 || true
if ip netns exec cli bash -c 'exec 3<>/dev/tcp/127.0.0.1/1080' 2>/dev/null; then
  r=$(fetch 1080 -dir down -size 262144 -conns 1 -repeat 1)
  ok=$(python3 -c 'import sys,json; d=json.loads(sys.argv[1]); print(1 if d["ok"]==1 and d["fail"]==0 else 0)' "$r")
  check "allowed_exits_direct_ok" "$ok" "$r"
else
  check "allowed_exits_direct_ok" 0 "client did not start"
fi
pkill -f "[p]aqet-new run -c $W/cli.yaml" 2>/dev/null || true; sleep 0.5

# 7) max_streams=1 limits concurrent streams
write_server '        - id: "acct-d"
          token_file: "/run/lab/keys/a.token"
          max_streams: 1
          max_sessions: 4'
sleep 0.5
write_client acct-d "$W/keys/a.token"
start_client_bg 1080 || true
if ip netns exec cli bash -c 'exec 3<>/dev/tcp/127.0.0.1/1080' 2>/dev/null; then
  rej0=$(metric srv 9101 paqet_account_streams_rejected_total)
  fetch_timeout 12 1080 -dir down -size 65536 -conns 4 -repeat 1 >"$W/streams.json" 2>&1 || true
  rej1=$(metric srv 9101 paqet_account_streams_rejected_total)
  check "max_streams_rejection" "$(python3 -c 'import sys; a=float(sys.argv[1]); b=float(sys.argv[2]); print(1 if b>a else 0)' "${rej0/MISSING/0}" "${rej1/MISSING/0}")" "rejected_total $rej0 -> $rej1; $(tail -1 "$W/streams.json")"
else
  check "max_streams_rejection" 0 "client did not start"
fi
pkill -f "[p]aqet-new run -c $W/cli.yaml" 2>/dev/null || true; sleep 0.5

# 8) max_sessions=1 refuses a second client
write_server '        - id: "acct-e"
          token_file: "/run/lab/keys/a.token"
          max_sessions: 1'
sleep 0.5
write_client acct-e "$W/keys/a.token" "" 1080
start_client_bg 1080 || true
if ip netns exec cli bash -c 'exec 3<>/dev/tcp/127.0.0.1/1080' 2>/dev/null; then
  fail0=$(metric srv 9101 paqet_account_auth_failures_total)
  write_client acct-e "$W/keys/a.token" "" 1081
  sed -i 's/127.0.0.1:9100/127.0.0.1:9102/; s/0.0.0.0:8081/0.0.0.0:8082/' "$W/cli.yaml"
  if run_client_expect_fail session2; then
    fail1=$(metric srv 9101 paqet_account_auth_failures_total)
    lim=$(grep -c "status 4" "$W/cli-session2.log" 2>/dev/null || true)
    ok=$(python3 -c 'import sys; print(1 if float(sys.argv[2])>float(sys.argv[1]) and int(sys.argv[3])>=1 else 0)' "${fail0/MISSING/0}" "${fail1/MISSING/0}" "${lim:-0}")
    check "max_sessions_refuses_second" "$ok" "second client exited; status4=$lim; auth_failures $fail0 -> $fail1"
  else
    check "max_sessions_refuses_second" 0 "second client unexpectedly started"
  fi
  # first client still serves traffic
  write_client acct-e "$W/keys/a.token" "" 1080
else
  check "max_sessions_refuses_second" 0 "first client did not start"
fi
if ip netns exec cli bash -c 'exec 3<>/dev/tcp/127.0.0.1/1080' 2>/dev/null; then
  r=$(fetch 1080 -dir down -size 262144 -conns 1 -repeat 1)
  ok=$(python3 -c 'import sys,json; d=json.loads(sys.argv[1]); print(1 if d["ok"]==1 and d["fail"]==0 else 0)' "$r")
  check "first_session_after_limit_ok" "$ok" "$r"
else
  check "first_session_after_limit_ok" 0 "first client stopped"
fi
pkill -f "[p]aqet-new run -c $W/cli.yaml" 2>/dev/null || true; sleep 0.5

# 9) bandwidth shaping: 800 kbps account
write_server '        - id: "acct-limited"
          token_file: "/run/lab/keys/limited.token"
          max_streams: 8
          max_sessions: 4
          bandwidth_kbps: 800'
sleep 0.5
write_client acct-limited "$W/keys/limited.token"
start_client_bg 1080 || true
if ip netns exec cli bash -c 'exec 3<>/dev/tcp/127.0.0.1/1080' 2>/dev/null; then
  lim0=$(metric srv 9101 paqet_account_bandwidth_limited_total)
  r=$(fetch_timeout 30 1080 -dir down -size 393216 -conns 1 -repeat 1)
  lim1=$(metric srv 9101 paqet_account_bandwidth_limited_total)
  ok=$(python3 -c 'import sys,json; d=json.loads(sys.argv[1]); print(1 if d["ok"]==1 and d["goodput_mbps"]<=1.15 else 0)' "$r")
  check "bandwidth_shaped" "$ok" "limited_total $lim0 -> $lim1; $r"
else
  check "bandwidth_shaped" 0 "client did not start"
fi
pkill -f "[p]aqet-new run -c $W/cli.yaml" 2>/dev/null || true; sleep 0.5

# 10) metrics endpoint content check (account + readiness metrics present)
body=$(http srv 9101 body /metrics)
missing=$(python3 - "$body" <<'PY'
import sys, re
body = sys.argv[1]
need = ["paqet_server_ready", "paqet_accounts_configured", "paqet_accounts_active_sessions",
        "paqet_account_auth_success_total", "paqet_account_auth_failures_total",
        "paqet_account_streams_rejected_total", "paqet_account_bandwidth_limited_total"]
print(",".join(n for n in need if not re.search(r"^" + re.escape(n) + r"(\{| )", body, re.M)))
PY
)
check "metrics_contract" "$([ -z "$missing" ] && echo 1 || echo 0)" "missing=${missing:-none}"

echo "FAILURES=$FAIL"
[ "$FAIL" -eq 0 ]
