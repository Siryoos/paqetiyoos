#!/usr/bin/env bash
# shellcheck disable=SC2094,SC2329 # SHA256SUMS is excluded from its own input; cleanup runs from the trap
# Soak driver entry point: verifies the artifact, applies the resource budget, runs soak72.py, always cleans up and
# always writes a report. See docs/production/SOAK-72H.md for the invocation on a remote host.
#
#   sudo soak72.sh run --bin FILE --sha256 HEX --commit SHA --hours H --out DIR
#   soak72.sh report DIR        re-evaluates the evidence; works while the soak is still running
#   sudo soak72.sh stop DIR     asks a running soak to stop; the result is then INTERRUPTED, never PASS
#
# Budget (environment): SOAK_MEM_MAX=6G SOAK_CPU_QUOTA=400% SOAK_EVIDENCE_MB=2048 SOAK_MIN_FREE_MB=2048
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd)
usage() { sed -n '3,11p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
cmd=${1:-}; [ $# -gt 0 ] && shift
case "$cmd" in
  report) exec python3 "$D/soak72.py" report "${1:?DIR}" ;;
  stop) kill -TERM "$(cat "${1:?DIR}/driver.pid")"; exit ;;
  run) ;;
  *) usage ;;
esac

BIN="" SHA="" COMMIT="" HOURS="" OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --bin) BIN=$2 ;; --sha256) SHA=$2 ;; --commit) COMMIT=$2 ;; --hours) HOURS=$2 ;; --out) OUT=$2 ;;
    *) usage ;;
  esac
  shift 2
done
[ -n "$BIN" ] && [ -n "$SHA" ] && [ -n "$COMMIT" ] && [ -n "$HOURS" ] && [ -n "$OUT" ] || usage
[ "$(id -u)" = 0 ] || { echo "must run as root"; exit 2; }
: "${SOAK_MEM_MAX:=6G}" "${SOAK_CPU_QUOTA:=400%}" "${SOAK_EVIDENCE_MB:=2048}" "${SOAK_MIN_FREE_MB:=2048}"
export SOAK_EVIDENCE_MB SOAK_MIN_FREE_MB

# ---- the artifact must be exactly the one that was asked for
echo "$SHA  $BIN" | sha256sum -c --quiet || { echo "refusing to soak: sha256 of $BIN is not $SHA"; exit 3; }
version=$("$BIN" version)
grep -qE "^Git Commit: +$COMMIT\$" <<<"$version" || { echo "refusing to soak: binary does not report commit $COMMIT"; echo "$version"; exit 3; }

# ---- one soak at a time, never on top of old evidence
exec 9>/run/lock/paqet-soak.lock
flock -n 9 || { echo "another soak is running on this machine"; exit 3; }
[ ! -e "$OUT/start.json" ] || { echo "$OUT already holds a soak; choose a new directory"; exit 3; }
mkdir -p "$OUT" "${BIN_DIR:=/opt/bin}"
free=$(df -Pm "$OUT" | awk 'NR==2{print $4}')
[ "$free" -ge $((SOAK_EVIDENCE_MB + SOAK_MIN_FREE_MB)) ] || { echo "only $free MB free in $OUT"; exit 3; }
install -m 0755 "$BIN" "$BIN_DIR/paqet-soak"
export BIN_DIR
printf '%s\n' "$version" "sha256: $SHA" > "$OUT/artifact.txt"

cleanup() {
  ip netns del cli 2>/dev/null || true
  ip netns del srv 2>/dev/null || true
  rm -f /run/lab/*.yaml /run/lab/tool.*.json "$BIN_DIR/paqet-soak" "$OUT/driver.pid"
}
trap cleanup EXIT

# The memory and CPU budget covers everything the soak starts. OOM inside the scope kills the soak, not the host.
rc=0
systemd-run --scope --quiet --collect -p "MemoryMax=$SOAK_MEM_MAX" -p MemorySwapMax=0 -p "CPUQuota=$SOAK_CPU_QUOTA" \
  python3 "$D/soak72.py" run --hours "$HOURS" --out "$OUT" 2>&1 9>&- | tee "$OUT/driver.log" || rc=$?
python3 "$D/soak72.py" report "$OUT" | tee "$OUT/report.md" || rc=$?
(cd "$OUT" && find . -type f ! -name SHA256SUMS ! -name driver.pid -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
tar -C "$(dirname "$OUT")" -czf "$OUT.tar.gz" "$(basename "$OUT")"
echo "evidence: $OUT.tar.gz"
exit $rc
