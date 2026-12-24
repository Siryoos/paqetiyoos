#!/usr/bin/env bash
# Fails on every staticcheck finding that is not listed in .github/staticcheck-baseline.txt. The baseline holds findings
# in code that existed when the gate was introduced (file, check, message; no line numbers). Entries that no longer
# occur also fail, so the list can only shrink.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
base=.github/staticcheck-baseline.txt
rc=0
out=$(go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 -f json ./...) || rc=$?
[ "$rc" -le 1 ] || { echo "staticcheck itself failed ($rc)"; exit "$rc"; }
found=$(jq -r --arg root "$PWD/" '[(.location.file | ltrimstr($root)), .code, (.message | gsub("\\s+$"; ""))] | join(" | ")' <<<"$out" | sort -u)
if ! diff <(grep -v '^#' "$base" | LC_ALL=C sort -u) <(LC_ALL=C sort -u <<<"$found" | sed '/^$/d'); then
  echo "Lines with '>' are new findings: fix them. Lines with '<' no longer occur: delete them from $base."
  exit 1
fi
