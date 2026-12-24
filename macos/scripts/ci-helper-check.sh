#!/bin/bash
# Installs, uses and removes the privileged helper on a disposable Mac (CI). It never connects: the kill switch and the
# routing would cut the machine off. usage: ci-helper-check.sh PAQET-BINARY HELPER-BINARY    (not as root; needs sudo)
#
# The payload is made of the two given programs and placeholders for sing-box and the rule sets, which only a connection
# would use. So this covers the installer, launchd, the socket and its access check, and the profile import - not the app
# bundle, and not a connection.
set -euo pipefail
[ -n "${CI:-}" ] || { echo "only for a disposable CI machine"; exit 1; }
R=$(mktemp -d)/res; I=$(cd "$(dirname "$0")" && pwd)/install-helper.sh; S=/var/run/paqetiyoos/helper.sock
mkdir -p "$R/bin" "$R/rules"
cp "$1" "$R/bin/paqetiyoos"; cp "$2" "$R/bin/paqetiyoos-helper"; printf '#!/bin/sh\nexit 1\n' > "$R/bin/sing-box"; chmod 755 "$R/bin/"*
for f in geoip-ir geosite-ir; do echo placeholder > "$R/rules/$f.srs"; done
(cd "$R/bin" && shasum -a 256 paqetiyoos sing-box paqetiyoos-helper > SHA256SUMS)
ok() { echo "PASS $1"; }; die() { echo "FAIL $1"; sudo tail -50 /Library/Logs/Paqetiyoos/*.log || true; exit 1; }
api() { curl -sS --max-time 20 --unix-socket "$S" "$@"; }

sudo "$I" install "$(id -u)" "$R" || die install
sudo launchctl print system/com.paqetiyoos.helper | grep -q 'state = running' || die "launchd does not run the helper"
ok "helper installed and run by launchd"
api http://x/v1/state | grep -q '"state":"disconnected"' || die state
sudo -u nobody curl -sS --max-time 5 --unix-socket "$S" http://x/v1/state >/dev/null 2>&1 && die "another user could use the socket"
ok "socket serves its owner and nobody else"

KEY=$(openssl rand -hex 24) TOKEN=$(openssl rand -hex 24) PIN=$(openssl rand -hex 32)
out=$(api -X POST --data-binary @- http://x/v1/import <<J
{"format":"paqet-profile","version":1,"name":"Test","server":{"addr":"198.51.100.7:9443","tls_spki_sha256":["$PIN"]},
"transport":{"protocol":"kcp","conn":1,"mode":"fast","mtu":1350,"block":"aes-128-gcm","key":"$KEY"},
"account":{"id":"acct-ci","token":"$TOKEN"},"exit":"","expires_at":null}
J
)
grep -q imported <<<"$out" || die "import: $out"
out=$out$(api http://x/v1/state)
grep -q '"has_account":true' <<<"$out" || die "the profile is not active"
case $out in *"$KEY"*|*"$TOKEN"*) die "the API returned a secret";; esac
P="/Library/Application Support/Paqetiyoos/profile.json"
[ "$(sudo stat -f '%u %Lp' "$P")" = "0 600" ] || die "profile.json is not root-only"
ok "profile imported, stored root-only, secrets not returned"
sudo launchctl kill SIGKILL system/com.paqetiyoos.helper; sleep 1
for _ in $(seq 40); do api http://x/v1/state 2>/dev/null | grep -q '"has_account":true' && break; sleep 0.5; done
api http://x/v1/state | grep -q '"has_account":true' || die "no restart after a crash"
ok "helper restarted by launchd after a crash, profile kept"

sudo "$I" purge "$(id -u)" "$R" || die purge
for f in /Library/PrivilegedHelperTools/Paqetiyoos /Library/LaunchDaemons/com.paqetiyoos.helper.plist "/Library/Application Support/Paqetiyoos" /var/run/paqetiyoos /Library/Logs/Paqetiyoos; do
  if sudo test -e "$f"; then die "left behind: $f"; fi
done
sudo launchctl print system/com.paqetiyoos.helper >/dev/null 2>&1 && die "daemon still registered"
if sudo pfctl -a com.apple/paqetiyoos -sr 2>/dev/null | grep -q .; then die "firewall rules left"; fi
ok "removed without a trace"
