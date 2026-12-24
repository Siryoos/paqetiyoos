#!/bin/bash
# Sign (already done by build-app.sh), package, notarize and staple Paqetiyoos.
#
# This is the distribution step. It refuses to run without a real Developer ID
# identity and notary credentials - it can never silently produce an ad-hoc
# artifact that looks official.
#
# Required:
#   CODESIGN_IDENTITY   e.g. "Developer ID Application: Name (TEAMID)"
#   NOTARY_PROFILE      a keychain profile made with:
#                         xcrun notarytool store-credentials NOTARY_PROFILE \
#                           --apple-id <id> --team-id <TEAMID> --password <app-specific-password>
#   (or APPLE_ID + TEAM_ID + NOTARY_PASSWORD in the environment)
#
# Output: macos/dist/Paqetiyoos-<version>.dmg (+ .sha256)
set -euo pipefail
cd "$(dirname "$0")/../.."

D=macos/dist
APP=$D/Paqetiyoos.app
: "${CODESIGN_IDENTITY:?set CODESIGN_IDENTITY to a Developer ID Application identity}"

VER=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Contents/Info.plist")
BUILD=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$APP/Contents/Info.plist")
DMG=$D/Paqetiyoos-$VER.dmg

[ -d "$APP" ] || { echo "missing $APP: run macos/scripts/build-app.sh first"; exit 1; }
xcrun --find notarytool >/dev/null 2>&1 || { echo "notarytool not found: it ships with Xcode (Command Line Tools alone are not enough)"; exit 1; }

# 0. The app must really be Developer ID signed, not ad-hoc.
codesign --verify --strict --verbose=2 "$APP"
if ! codesign -d --verbose=4 "$APP" 2>&1 | grep -q "Authority=Developer ID Application"; then
  echo "refusing: $APP is not signed with a Developer ID Application identity"
  exit 1
fi

# 1. Notarize the app itself (zipped) and staple the ticket to the bundle, so
#    the app validates even offline. The DMG is notarized again afterwards.
ZIP=$D/Paqetiyoos-$VER.zip
ditto -c -k --keepParent "$APP" "$ZIP"
if [ -n "${NOTARY_PROFILE:-}" ]; then
  NOTARY=(--keychain-profile "$NOTARY_PROFILE")
else
  : "${APPLE_ID:?set NOTARY_PROFILE or APPLE_ID+TEAM_ID+NOTARY_PASSWORD}"
  : "${TEAM_ID:?}"; : "${NOTARY_PASSWORD:?}"
  NOTARY=(--apple-id "$APPLE_ID" --team-id "$TEAM_ID" --password "$NOTARY_PASSWORD")
fi
xcrun notarytool submit "$ZIP" "${NOTARY[@]}" --wait
xcrun stapler staple "$APP"

# 2. Build the drag-install DMG (app + /Applications link).
STAGE=$(mktemp -d)/Paqetiyoos
mkdir -p "$STAGE"
ditto "$APP" "$STAGE/Paqetiyoos.app"
ln -s /Applications "$STAGE/Applications"
rm -f "$DMG"
hdiutil create -volname "Paqetiyoos $VER" -srcfolder "$STAGE" -ov -format UDZO "$DMG"

# 3. Notarize and staple the DMG.
xcrun notarytool submit "$DMG" "${NOTARY[@]}" --wait
xcrun stapler staple "$DMG"

# 4. Verify exactly what a user would get.
codesign --verify --deep --strict --verbose=2 "$APP"
xcrun stapler validate "$APP"
xcrun stapler validate "$DMG"
spctl --assess --type execute --verbose=4 "$APP"
spctl --assess --type open --context context:primary-signature --verbose=4 "$DMG"
( cd "$D" && shasum -a 256 "$(basename "$DMG")" > "$(basename "$DMG").sha256" )
echo "notarized and stapled: $DMG (build $BUILD)"
cat "$DMG.sha256"
