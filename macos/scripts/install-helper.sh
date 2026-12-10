#!/bin/bash
# Runs as root (the app starts it through the macOS administrator prompt).
#   install-helper.sh install|uninstall|purge <uid> <resources-dir>
# Installs ONLY: /Library/PrivilegedHelperTools/Paqetiyoos, the LaunchDaemon
# com.paqetiyoos.helper, /Library/Application Support/Paqetiyoos, logs, run dir.
# It never touches other VPN profiles, existing pf rulesets, or DNS settings.
set -euo pipefail
PATH=/usr/bin:/bin:/usr/sbin:/sbin   # never trust an inherited PATH as root
verb=${1:?}; uid=${2:?}; res=${3:?}
BIN=/Library/PrivilegedHelperTools/Paqetiyoos
SUP="/Library/Application Support/Paqetiyoos"
PLIST=/Library/LaunchDaemons/com.paqetiyoos.helper.plist
LABEL=com.paqetiyoos.helper

GROUP=_paqetiyoos

# Stop the daemon, then let the *installed root-owned* helper undo anything left
# behind. It kills only the child pids it recorded (verified by executable path)
# and releases only its own pf anchor/enable token. Nothing is ever killed by
# name, and a user-writable binary from the app bundle is never executed as root.
stop() {
  launchctl bootout system/$LABEL 2>/dev/null || true
  if [ -x "$BIN/paqetiyoos-helper" ] && [ ! -L "$BIN/paqetiyoos-helper" ] \
     && [ "$(stat -f %u "$BIN/paqetiyoos-helper")" = 0 ] \
     && "$BIN/paqetiyoos-helper" -version 2>/dev/null | grep -q "caps=recover"; then
    "$BIN/paqetiyoos-helper" -recover || true
  fi
  /sbin/pfctl -a com.apple/paqetiyoos -F all 2>/dev/null || true   # our own anchor only
  rm -f /var/db/paqetiyoos-state.json
}

ensure_group() {
  if ! dscl . -read /Groups/$GROUP PrimaryGroupID >/dev/null 2>&1; then
    # pick a free gid in the system range (200-399)
    gid=399; while dscl . -search /Groups PrimaryGroupID $gid 2>/dev/null | grep -q .; do gid=$((gid-1)); [ $gid -gt 200 ] || { echo "no free gid"; exit 5; }; done
    dscl . -create /Groups/$GROUP
    dscl . -create /Groups/$GROUP PrimaryGroupID $gid
    dscl . -create /Groups/$GROUP RealName "Paqetiyoos egress"
  fi
}

# Refuse symlinks or foreign ownership on the privileged directories.
safe_dir() {
  [ ! -L "$1" ] || { echo "refusing: $1 is a symlink"; exit 6; }
  mkdir -p "$1"
  chown root:wheel "$1"; chmod "$2" "$1"
}

# The app bundle is user-owned by design (it lives in ~/Applications). We can
# never make it trusted like a signed system binary, but we refuse symlinks,
# foreign owners and group/world-writable files so another local account cannot
# swap the payload. The checksums are checked after these ownership checks.
check_payload() {
  case "$res" in /*) ;; *) echo "resources dir must be absolute"; exit 3;; esac
  [ -d "$res/bin" ] && [ ! -L "$res/bin" ] || { echo "missing $res/bin"; exit 3; }
  [ "$(stat -f %u "$res/bin")" = "$uid" ] || [ "$(stat -f %u "$res/bin")" = 0 ] || { echo "foreign owner on $res/bin"; exit 3; }
  [ $(( 0$(stat -f %Lp "$res/bin") & 022 )) -eq 0 ] || { echo "group/world-writable $res/bin"; exit 3; }
  for f in paqetiyoos sing-box paqetiyoos-helper SHA256SUMS; do
    [ -f "$res/bin/$f" ] && [ ! -L "$res/bin/$f" ] || { echo "missing regular file $res/bin/$f"; exit 3; }
    [ "$(stat -f %u "$res/bin/$f")" = "$uid" ] || [ "$(stat -f %u "$res/bin/$f")" = 0 ] || { echo "foreign owner on $res/bin/$f"; exit 3; }
    [ $(( 0$(stat -f %Lp "$res/bin/$f") & 022 )) -eq 0 ] || { echo "group/world-writable $res/bin/$f"; exit 3; }
  done
  for f in geoip-ir.srs geosite-ir.srs; do [ -f "$res/rules/$f" ] && [ ! -L "$res/rules/$f" ] || { echo "missing $res/rules/$f"; exit 3; }; done
}

# When the payload is Developer ID signed, verify the signature chain and that
# every executable shares the app's Team ID before installing any of them as
# root. An ad-hoc payload has no identity to verify and keeps the ownership +
# checksum checks above (clearly not a distribution-grade trust anchor).
verify_signatures() {
  local appbin="$res/../MacOS/Paqetiyoos" team t
  [ -f "$appbin" ] || return 0
  team=$(codesign -d --verbose=4 "$appbin" 2>&1 | sed -n 's/^TeamIdentifier=//p')
  case "$team" in ''|'not set') return 0;; esac
  codesign --verify --strict "$appbin" || { echo "invalid app signature"; exit 3; }
  for f in paqetiyoos sing-box paqetiyoos-helper; do
    codesign --verify --strict "$res/bin/$f" || { echo "invalid signature on $f"; exit 3; }
    t=$(codesign -d --verbose=4 "$res/bin/$f" 2>&1 | sed -n 's/^TeamIdentifier=//p')
    [ "$t" = "$team" ] || { echo "Team ID mismatch on $f ($t != $team)"; exit 3; }
  done
  echo "signatures verified (Team ID $team)"
}

case "$verb" in
install)
  case "$uid" in ''|*[!0-9]*) echo "refusing non-numeric uid"; exit 2;; esac
  [ "$uid" -gt 0 ] && [ "$uid" -lt 60000 ] || { echo "refusing uid $uid"; exit 2; }
  check_payload
  # the bundled binaries must match the checksums the build recorded
  ( cd "$res/bin" && shasum -a 256 -c SHA256SUMS >/dev/null ) || { echo "bundled binaries do not match SHA256SUMS"; exit 3; }
  verify_signatures
  stop
  ensure_group
  safe_dir "$BIN" 755; safe_dir "$SUP" 700; safe_dir "$SUP/rules" 755
  safe_dir /Library/Logs/Paqetiyoos 755; safe_dir /var/run/paqetiyoos 755
  install -m 755 -o root -g wheel "$res/bin/paqetiyoos" "$res/bin/sing-box" "$res/bin/paqetiyoos-helper" "$BIN/"
  for r in geoip-ir.srs geosite-ir.srs; do
    cmp -s "$res/rules/$r" "$SUP/rules/$r" || install -m 644 "$res/rules/$r" "$SUP/rules/$r"
  done
  cat > "$PLIST" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$LABEL</string>
<key>ProgramArguments</key><array><string>$BIN/paqetiyoos-helper</string><string>-uid</string><string>$uid</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>ExitTimeOut</key><integer>20</integer>
<key>StandardErrorPath</key><string>/Library/Logs/Paqetiyoos/helper.stderr.log</string>
</dict></plist>
P
  chown root:wheel "$PLIST"; chmod 644 "$PLIST"
  launchctl bootstrap system "$PLIST"
  for i in $(seq 1 20); do [ -S /var/run/paqetiyoos/helper.sock ] && break; sleep 0.5; done
  [ -S /var/run/paqetiyoos/helper.sock ] && echo installed || { echo "helper socket did not appear"; exit 4; }
  ;;
uninstall|purge)
  stop
  rm -f "$PLIST"
  rm -rf "$BIN" /var/run/paqetiyoos
  dscl . -delete /Groups/$GROUP 2>/dev/null || true
  [ "$verb" = purge ] && rm -rf "$SUP" /Library/Logs/Paqetiyoos
  echo "removed ($verb): networking is as before (no DNS/route/pf changes were ever made outside the anchor)"
  ;;
*) echo "usage: $0 install|uninstall|purge uid resdir"; exit 1;;
esac
