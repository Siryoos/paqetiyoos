#!/usr/bin/env bash
# Runs the built image the way the Helm chart does (template rendering, gateway discovery, UID 0 with every capability
# dropped except the listed ones, read-only root) and moves checksummed data through client and server containers.
# usage: sudo container_smoke.sh IMAGE OUT_DIR       Only for disposable machines: it needs Docker and creates a network.
set -uo pipefail
IMAGE=${1:?image} OUT=${2:?output directory}
mkdir -p "$OUT"; : > "$OUT/smoke.jsonl"
T=$(mktemp -d) NET=paqet-smoke FAIL=0
cleanup() { docker rm -f smoke-srv smoke-cli smoke-bad smoke-sink >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; }
trap 'cleanup; rm -rf "$T"' EXIT
check() { # name ok detail
  local s=PASS; [ "$2" = 1 ] || { s=FAIL; FAIL=$((FAIL + 1)); }
  python3 -c 'import sys,json; print(json.dumps(dict(zip(("check","status","detail"),sys.argv[1:]))))' "$1" "$s" "$3" | tee -a "$OUT/smoke.jsonl"
}

mkdir "$T/srv" "$T/cli"
openssl rand -hex 32 > "$T/srv/kcp.key"; cp "$T/srv/kcp.key" "$T/cli/"
openssl rand -hex 32 > "$T/srv/a.token"; cp "$T/srv/a.token" "$T/cli/"
openssl rand -hex 32 > "$T/cli/wrong.token"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=smoke -keyout "$T/srv/tls.key" -out "$T/srv/tls.crt" 2>/dev/null
SPKI=$(openssl x509 -in "$T/srv/tls.crt" -pubkey -noout | openssl pkey -pubin -outform der | sha256sum | cut -d' ' -f1)
chown -R 0:0 "$T"; chmod -R go= "$T"

cat > "$T/srv.tmpl" <<'YAML'
role: server
log: {level: info}
listen: {addr: ":9999"}
network: {interface: "__INTERFACE__", ipv4: {addr: "__POD_IP__:9999", router_mac: "__ROUTER_MAC__"}}
transport:
  protocol: kcp
  kcp: {mode: fast, block: aes-128-gcm, key_file: /etc/paqet/secrets/kcp.key, replay_guard: true}
  tls: {enabled: true, cert_file: /etc/paqet/secrets/tls.crt, key_file: /etc/paqet/secrets/tls.key}
security: {strict: true}
accounts:
  enabled: true
  require: true
  list: [{id: smoke, token_file: /etc/paqet/secrets/a.token}]
exits: [{tag: direct, label: Direct, country: DE, kind: direct}]
metrics: {listen: "127.0.0.1:9101"}
health: {listen: "0.0.0.0:8080"}
YAML
client_template() { # server-ip token-file
  cat <<YAML
role: client
log: {level: info}
socks5: [{listen: "127.0.0.1:1080"}]
network: {interface: "__INTERFACE__", ipv4: {addr: "__POD_IP__:0", router_mac: "__ROUTER_MAC__"}}
server: {addr: "$1:9999"}
transport:
  protocol: kcp
  connect_ack: true
  kcp: {mode: fast, block: aes-128-gcm, key_file: /etc/paqet/secrets/kcp.key}
  tls: {enabled: true, server_spki_sha256: ["$SPKI"]}
security: {strict: true}
account: {id: smoke, token_file: /etc/paqet/secrets/$2}
health: {listen: "0.0.0.0:8081"}
YAML
}
run() { # name config-template secrets-dir extra docker arguments...
  local name=$1 tmpl=$2 sec=$3; shift 3
  docker run -d --name "$name" --network $NET --user 0 --read-only --tmpfs /run/paqet:size=1m --tmpfs /tmp:size=16m \
    --security-opt no-new-privileges --cap-drop ALL --cap-add NET_RAW -e PAQET_RAW_PORT=9999 \
    -v "$tmpl:/etc/paqet/config.yaml.tmpl:ro" -v "$sec:/etc/paqet/secrets:ro" "$@" "$IMAGE" >/dev/null
}
ip_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
ready() { # container port
  for _ in $(seq 1 60); do
    [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ] || return 1
    docker exec "$1" curl -fsS -m 2 -o /dev/null "http://127.0.0.1:$2/readyz" 2>/dev/null && return 0
    sleep 0.5
  done
  return 1
}
good() { python3 -c 'import sys,json; d=json.loads(sys.argv[1]); sys.exit(not (d["ok"]==4 and d["fail"]==0 and d["checksum_mismatch"]==0 and d["bytes"]==4*int(sys.argv[2])))' "$1" "$2" 2>/dev/null; }

scenario() { # label extra docker arguments for both endpoints...
  local label=$1 sink r d n; shift
  cleanup; docker network create $NET >/dev/null
  docker run -d --name smoke-sink --network $NET --cap-drop ALL --read-only --entrypoint /usr/local/bin/labtool "$IMAGE" serve -listen :7000 >/dev/null
  sink=$(ip_of smoke-sink)
  run smoke-srv "$T/srv.tmpl" "$T/srv" "$@"
  if ready smoke-srv 8080; then check "$label/server_ready" 1 "entrypoint rendered the config and the server is ready"
  else check "$label/server_ready" 0 "$(docker logs smoke-srv 2>&1 | tail -3)"; docker logs smoke-srv > "$OUT/$label-srv.log" 2>&1; return; fi
  client_template "$(ip_of smoke-srv)" a.token > "$T/cli.tmpl"
  run smoke-cli "$T/cli.tmpl" "$T/cli" "$@"
  if ready smoke-cli 8081; then
    check "$label/client_ready" 1 "client authenticated and is ready"
    for d in down up; do
      r=$(docker exec smoke-cli timeout 100 labtool fetch -target "$sink:7000" -dir $d -size 8388608 -conns 4 -repeat 1 2>&1 | tail -1)
      n=0; good "$r" 8388608 && n=1
      check "$label/transfer_$d" $n "$r"
    done
    # the data went through the tunnel server, over raw frames: it accepted the streams and owns no socket on the port
    n=$(docker logs smoke-srv 2>&1 | grep -c "$sink:7000"); r=$(docker exec smoke-srv ss -Htan | grep -c ':9999 ')
    check "$label/through_raw_tunnel" "$([ "$n" -ge 8 ] && [ "$r" = 0 ] && echo 1 || echo 0)" "streams logged by the server=$n, kernel sockets on the tunnel port=$r"
    # negative control: the same container with a wrong token must be turned away
    client_template "$(ip_of smoke-srv)" wrong.token > "$T/bad.tmpl"
    run smoke-bad "$T/bad.tmpl" "$T/cli" "$@"
    # A refused client keeps retrying with backoff by design (a restored account recovers without a restart);
    # the refusal is proved by its log line and by the process staying unauthenticated.
    sleep 3
    n=$(docker inspect -f '{{.State.Running}}' smoke-bad 2>/dev/null || echo false); r=$(docker logs smoke-bad 2>&1 | grep -c "status 5[^0-9]")
    check "$label/wrong_token_refused" "$([ "$n" = true ] && [ "$r" -ge 1 ] && echo 1 || echo 0)" "still running=$n, log lines with status 5=$r"
  else check "$label/client_ready" 0 "$(docker logs smoke-cli 2>&1 | tail -3)"; fi
  for d in srv cli bad; do docker logs "smoke-$d" > "$OUT/$label-$d.log" 2>&1; done
}
scenario net-raw
scenario net-raw-iptables --cap-add NET_ADMIN -e PAQET_POD_LOCAL_IPTABLES=1
if grep -qFf <(cat "$T"/srv/*.key "$T"/srv/*.token "$T"/cli/wrong.token | grep -v -- -----) "$OUT"/*; then rm -f "$OUT"/*.log; check no_secret_in_output 0 "a secret appeared; logs deleted"; else check no_secret_in_output 1 "none"; fi
echo "FAILURES=$FAIL"
[ "$FAIL" = 0 ]
