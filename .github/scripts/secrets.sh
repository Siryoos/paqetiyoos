#!/usr/bin/env bash
# Scans the whole git history with TruffleHog and fails on every finding, verified or not, that is not listed by its
# exact commit:file:detector:line in .github/trufflehog-ignore.txt. TruffleHog has no such list of its own and does not
# read .gitleaksignore; its path and detector filters would also hide real secrets. Values are never printed.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
image=ghcr.io/trufflesecurity/trufflehog:3.100.1@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452
out=$(mktemp)
trap 'rm -f "$out"' EXIT
docker run --rm -v "$PWD:/repo:ro" "$image" git file:///repo --json --no-update --fail-on-scan-errors > "$out"
# a verified secret is never ignored
jq -r 'select(.DetectorName) | .SourceMetadata.Data.Git as $g
  | (if .Verified then "VERIFIED:" else "" end) + ([$g.commit, $g.file, .DetectorName, ($g.line | tostring)] | join(":"))' "$out" | LC_ALL=C sort -u > "$out.found"
new=$(grep -vxFf <(grep -v '^#' .github/trufflehog-ignore.txt | sed '/^$/d') "$out.found" || true)
echo "$(wc -l < "$out.found") finding(s) in the history"
rm -f "$out.found"
if [ -n "$new" ]; then
  echo "Not in .github/trufflehog-ignore.txt:"
  echo "$new"
  exit 1
fi
