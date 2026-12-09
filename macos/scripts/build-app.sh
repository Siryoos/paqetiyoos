#!/bin/bash
# Build Paqetiyoos.app (Apple Silicon). Light work only: Go builds take seconds,
# the Swift build is the one thing that must run on macOS. Output: macos/dist/.
set -euo pipefail
cd "$(dirname "$0")/../.."          # repo root
ROOT=$PWD; M=$ROOT/macos; D=$M/dist; V=$M/vendor
VER=${VERSION:-0.1.0-experimental.1}
COMMIT=$(git rev-parse --short=12 HEAD); DIRTY=$(git diff --quiet -- . ':!.gitignore' && echo clean || echo dirty)
rm -rf "$D"; mkdir -p "$D" "$V"
. "$M/THIRD_PARTY.lock"

# 1. pinned sing-box (checksum verified)
if [ ! -x "$V/sing-box" ]; then
  curl -sL -o "$V/sb.tgz" "$sing_box_url"
  echo "$sing_box_tarball_sha256  $V/sb.tgz" | shasum -a 256 -c -
  tar -xzf "$V/sb.tgz" -C "$V" --strip-components=1 --include='*/sing-box' --include='*/LICENSE'
fi
[ -f "$V/LICENSE" ] && cp "$V/LICENSE" "$V/sing-box.LICENSE"
# 2. rule sets (pinned sha256 from THIRD_PARTY.lock; fresh copy each build, hashes recorded below)
mkdir -p "$V/rules"
for f in geoip-ir geosite-ir; do
  curl -sf -o "$V/rules/$f.srs" "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/$f.srs"
  [ "$(head -c3 "$V/rules/$f.srs")" = SRS ] || { echo "bad rule set $f"; exit 1; }
  pin_var=iran_rules_sha256_$(echo "$f" | tr '-' '_')
  pin=${!pin_var}
  [ "$(shasum -a 256 "$V/rules/$f.srs" | cut -d' ' -f1)" = "$pin" ] || {
    echo "rule set $f changed upstream (pin $pin); review it and bump $pin_var in macos/THIRD_PARTY.lock"; exit 1; }
done

# 3. Go binaries (engine needs cgo/libpcap, present in the macOS SDK)
# -buildvcs=false: git metadata (revision/time/dirty flag) must not leak into
# the binaries - version and commit are already in -ldflags - so the same tree
# builds bit-identically.
BUILT=$(git show -s --format=%cI HEAD)
LD_ENGINE="-s -w -X paqet/cmd/version.Version=$VER -X paqet/cmd/version.GitCommit=$COMMIT -X paqet/cmd/version.GitTag=$VER -X paqet/cmd/version.BuildTime=$BUILT"
LD_HELPER="-s -w -X main.version=$VER+$COMMIT"
GOOS=darwin GOARCH=arm64 CGO_ENABLED=1 go build -buildvcs=false -trimpath -ldflags "$LD_ENGINE" -o "$D/paqetiyoos" ./cmd
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "$LD_HELPER" -o "$D/paqetiyoos-helper" ./macos/helper

# 4. SwiftUI app
( cd "$M/App" && swift build -c release --product Paqetiyoos )
APPBIN=$(cd "$M/App" && swift build -c release --show-bin-path)/Paqetiyoos

# 5. bundle
A=$D/Paqetiyoos.app; mkdir -p "$A/Contents/MacOS" "$A/Contents/Resources/bin" "$A/Contents/Resources/rules" "$A/Contents/Resources/licenses"
cp "$APPBIN" "$A/Contents/MacOS/Paqetiyoos"
cp "$D/paqetiyoos" "$D/paqetiyoos-helper" "$V/sing-box" "$A/Contents/Resources/bin/"
[ -f "$M/assets/AppIcon.icns" ] || bash "$M/scripts/make-icon.sh"
cp "$M/assets/AppIcon.icns" "$A/Contents/Resources/"
cp "$M/assets/MenuBarTemplate.png" "$M/assets/MenuBarTemplate@2x.png" "$A/Contents/Resources/"
cp "$V"/rules/*.srs "$A/Contents/Resources/rules/"
cp "$M/scripts/install-helper.sh" "$A/Contents/Resources/"
cp "$V/sing-box.LICENSE" "$A/Contents/Resources/licenses/sing-box-GPL-3.0.txt" 2>/dev/null || true
cp "$M/THIRD_PARTY.lock" "$A/Contents/Resources/licenses/"
( cd "$A/Contents/Resources/bin" && shasum -a 256 paqetiyoos sing-box paqetiyoos-helper > SHA256SUMS )
cat > "$A/Contents/Info.plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Paqetiyoos</string>
<key>CFBundleDisplayName</key><string>Paqetiyoos</string>
<key>CFBundleIdentifier</key><string>com.paqetiyoos.app</string>
<key>CFBundleExecutable</key><string>Paqetiyoos</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundleVersion</key><string>$VER</string>
<key>CFBundleShortVersionString</key><string>$VER</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
P
codesign --force --deep -s - "$A" 2>&1 | tail -1

# 6. provenance
{
  echo "{"
  echo "  \"version\": \"$VER\", \"commit\": \"$COMMIT\", \"tree\": \"$DIRTY\","
  echo "  \"built\": \"$(date -u +%FT%TZ)\", \"go\": \"$(go version | cut -d' ' -f3)\", \"swift\": \"$(swift --version 2>&1 | head -1 | tr -d '\"')\","
  echo "  \"sha256\": {"
  for f in "$D/paqetiyoos" "$D/paqetiyoos-helper" "$V/sing-box" "$A/Contents/MacOS/Paqetiyoos" "$V/rules/geoip-ir.srs" "$V/rules/geosite-ir.srs"; do
    echo "    \"$(basename "$f")\": \"$(shasum -a 256 "$f" | cut -d' ' -f1)\","
  done
  echo "    \"_\": \"\""
  echo "  }"
  echo "}"
} > "$D/PROVENANCE.json"
echo "built $A"; cat "$D/PROVENANCE.json"
