#!/usr/bin/env bash
# third_party/kcp-go must be the released module plus PATCH.diff and nothing else.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
version=v5.7.8
grep -qF "github.com/xtaci/kcp-go/v5 $version => ./third_party/kcp-go" go.mod
# from another directory, so that the replacement does not apply; the checksum database verifies the download
src=$(cd / && GOFLAGS=-mod=mod go mod download -json "github.com/xtaci/kcp-go/v5@$version" | jq -r .Dir)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -r "$src/." "$tmp/"
chmod -R u+w "$tmp"
patch -s -d "$tmp" -p1 < third_party/kcp-go/PATCH.diff
(cd "$tmp" && find . -name '*_test.go' -delete && rm -rf examples assets wireshark ./*.md .gitignore .travis.yml .github)
diff -r -x PATCH.diff "$tmp" third_party/kcp-go
echo "third_party/kcp-go: $version plus PATCH.diff"
