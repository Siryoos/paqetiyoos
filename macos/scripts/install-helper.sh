#!/bin/bash
# Runs as root (the app starts it through the macOS administrator prompt).
#   install-helper.sh install|uninstall|purge <uid> <resources-dir>
# Installs ONLY: /Library/PrivilegedHelperTools/Paqetiyoos, the LaunchDaemon
# com.paqetiyoos.helper, /Library/Application Support/Paqetiyoos, logs, run dir.
# It never touches other VPN profiles, existing pf rulesets, or DNS settings.
set -euo pipefail
verb=${1:?}; uid=${2:?}; res=${3:?}
BIN=/Library/PrivilegedHelperTools/Paqetiyoos
SUP="/Library/Application Support/Paqetiyoos"
PLIST=/Library/LaunchDaemons/com.paqetiyoos.helper.plist
LABEL=com.paqetiyoos.helper

stop() {
  launchctl bootout system/$LABEL 2>/dev/null || true
  # helper tears down on SIGTERM; make sure nothing is left behind regardless
  pkill -x sing-box 2>/dev/null || true
  pkill -x paqetiyoos 2>/dev/null || true
  /sbin/pfctl -a com.apple/paqetiyoos -F all 2>/dev/null || true
  rm -f /var/db/paqetiyoos-state.json
}

case "$verb" in
install)
  [ "$uid" -gt 0 ] || { echo "refusing uid $uid"; exit 2; }
  for f in paqetiyoos sing-box paqetiyoos-helper; do [ -x "$res/bin/$f" ] || { echo "missing $res/bin/$f"; exit 3; }; done
  stop
  mkdir -p "$BIN" "$SUP/rules" /Library/Logs/Paqetiyoos /var/run/paqetiyoos
  chmod 700 "$SUP"; chmod 755 /var/run/paqetiyoos
  install -m 755 -o root -g wheel "$res/bin/paqetiyoos" "$res/bin/sing-box" "$res/bin/paqetiyoos-helper" "$BIN/"
  for r in geoip-ir.srs geosite-ir.srs; do [ -f "$SUP/rules/$r" ] || install -m 644 "$res/rules/$r" "$SUP/rules/$r"; done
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
  [ "$verb" = purge ] && rm -rf "$SUP" /Library/Logs/Paqetiyoos
  echo "removed ($verb): networking is as before (no DNS/route/pf changes were ever made outside the anchor)"
  ;;
*) echo "usage: $0 install|uninstall|purge uid resdir"; exit 1;;
esac
