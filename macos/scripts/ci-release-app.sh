#!/bin/bash
# Builds, signs and notarizes the app in CI. Without the Apple credentials it says so and stops successfully: nothing
# unsigned is published, and Gatekeeper is never worked around.
#
# Needs these secrets as environment variables:
#   MACOS_CERT_P12_BASE64, MACOS_CERT_PASSWORD   a "Developer ID Application" certificate with its key
#   CODESIGN_IDENTITY                            "Developer ID Application: Name (TEAMID)"
#   APPLE_ID, TEAM_ID, NOTARY_PASSWORD           for notarytool (an app-specific password)
set -euo pipefail
cd "$(dirname "$0")/../.."
missing=()
for v in MACOS_CERT_P12_BASE64 MACOS_CERT_PASSWORD CODESIGN_IDENTITY APPLE_ID TEAM_ID NOTARY_PASSWORD; do
  [ -n "${!v:-}" ] || missing+=("$v")
done
if [ ${#missing[@]} -gt 0 ]; then
  m="Signing and notarization SKIPPED: the repository has no secret ${missing[*]}. They need an Apple Developer Program membership."
  echo "::notice title=macOS app not signed::$m"
  echo "$m" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
  exit 0
fi
K=$RUNNER_TEMP/sign.keychain-db; P=$(openssl rand -hex 16); C=$RUNNER_TEMP/cert.p12
trap 'rm -f "$C"; security delete-keychain "$K" 2>/dev/null || true' EXIT
(umask 077; base64 --decode <<<"$MACOS_CERT_P12_BASE64" > "$C")
security create-keychain -p "$P" "$K"
security set-keychain-settings -lut 3600 "$K"
security unlock-keychain -p "$P" "$K"
security import "$C" -k "$K" -P "$MACOS_CERT_PASSWORD" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple: -s -k "$P" "$K" >/dev/null
security list-keychains -d user -s "$K" "$(security default-keychain -d user | tr -d ' "')"
bash macos/scripts/build-app.sh
bash macos/scripts/notarize-dmg.sh
