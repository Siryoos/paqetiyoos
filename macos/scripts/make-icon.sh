#!/bin/bash
# Regenerate AppIcon.icns from the committed 1024 px master (sips+iconutil only).
set -euo pipefail
cd "$(dirname "$0")/../assets"
SRC=AppIcon-1024.png
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
ICON="$TMP/AppIcon.iconset"
mkdir -p "$ICON"
gen() { sips -z "$2" "$2" "$SRC" --out "$ICON/icon_$1.png" >/dev/null; }
gen 16x16 16;      gen 16x16@2x 32
gen 32x32 32;      gen 32x32@2x 64
gen 128x128 128;   gen 128x128@2x 256
gen 256x256 256;   gen 256x256@2x 512
gen 512x512 512;   gen 512x512@2x 1024
iconutil -c icns "$ICON" -o AppIcon.icns
echo "wrote $(pwd)/AppIcon.icns"
