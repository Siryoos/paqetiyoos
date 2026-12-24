#!/usr/bin/env bash
# Describes the archives of one platform: SBOMs, manifest (with what is missing) and checksums.
# usage: package.sh PLATFORM VERSION DIR      platform: linux, darwin, windows
#        package.sh all VERSION DIR           merges the platform packages; exit 4 if a platform is incomplete
set -euo pipefail
platform=$1 version=$2; cd "$3"
case $platform in
  linux) ext=tar.gz archs="amd64 arm64 arm32 mips mipsle mips64 mips64le" ;;
  darwin) ext=tar.gz archs="amd64 arm64" ;;
  windows) ext=zip archs="amd64" ;;
  all)
    for f in SHA256SUMS-*; do if [ -e "$f" ]; then sha256sum -c "$f"; fi; done
    python3 - "$version" "$GITHUB_SHA" "$GITHUB_RUN_ID" <<'PY'
import json, os, sys
version, commit, run = sys.argv[1:]
doc = {"version": version, "commit": commit, "workflow_run": run, "platforms": {}}
for p in ("linux", "darwin", "windows"):
    f = f"MANIFEST-{p}.json"
    m = json.load(open(f)) if os.path.exists(f) else {"commit": commit, "version": version, "built": [], "missing": [f"all {p} archives"]}
    assert (m["commit"], m["version"]) == (commit, version), f"{f} belongs to another build"
    doc["platforms"][p] = {"status": "complete" if not m["missing"] else "incomplete" if m["built"] else "missing", "built": m["built"], "missing": m["missing"]}
doc["missing"] = [x for p in doc["platforms"].values() for x in p["missing"]]
doc["complete"] = not doc["missing"]
json.dump(doc, open("MANIFEST.json", "w"), indent=1)
with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as s:
    print(f"### Candidate {version}: {'complete' if doc['complete'] else 'INCOMPLETE'}\n\n| platform | status | built | missing |\n|---|---|---|---|", file=s)
    for p, v in doc["platforms"].items(): print(f"| {p} | {v['status']} | {len(v['built'])} | {', '.join(v['missing']) or '-'} |", file=s)
PY
    find . -maxdepth 1 -type f ! -name 'SHA256SUMS*' -printf '%P\0' | sort -z | xargs -0 sha256sum > SHA256SUMS.new
    mv SHA256SUMS.new SHA256SUMS
    sha256sum -c --quiet SHA256SUMS
    jq -e .complete MANIFEST.json > /dev/null || exit 4
    exit ;;
  *) echo "unknown platform $platform"; exit 2 ;;
esac

built=() missing=()
for arch in $archs; do
  a="paqet-$platform-$arch-$version.$ext"
  if [ ! -e "$a" ]; then missing+=("$a"); continue; fi
  built+=("$a")
  x=$(mktemp -d)
  case $a in *.zip) unzip -q "$a" -d "$x" ;; *) tar -xzf "$a" -C "$x" ;; esac
  (cd "$x" && sha256sum paqet_*) >> "BINARIES-$platform.sha256"
  "$RUNNER_TEMP/tools/syft" scan "dir:$x" -q --source-name "paqet-$platform-$arch" --source-version "$version" -o "spdx-json=$a.spdx.json"
  [ "$(jq '.packages | length' "$a.spdx.json")" -gt 5 ] || { echo "SBOM of $a lists no dependencies"; exit 1; }
done
[ ${#built[@]} -gt 0 ] || { echo "no archive for $platform"; exit 1; }
jq -n --arg platform "$platform" --arg version "$version" --arg commit "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" --arg go "$GO_VERSION" --arg libpcap "$LIBPCAP_VERSION" \
  --argjson built "$(jq -nc '$ARGS.positional' --args -- "${built[@]}")" --argjson missing "$(jq -nc '$ARGS.positional' --args -- ${missing[@]+"${missing[@]}"})" \
  '{platform:$platform, version:$version, commit:$commit, workflow_run:$run, go:$go, libpcap:(if $platform=="linux" then $libpcap else null end), built:$built, missing:$missing}' > "MANIFEST-$platform.json"
find . -maxdepth 1 -type f ! -name 'SHA256SUMS*' -printf '%P\0' | sort -z | xargs -0 sha256sum > "SHA256SUMS-$platform"
sha256sum -c "SHA256SUMS-$platform"
{ echo "### $platform $version"; echo; echo '```'; cat "MANIFEST-$platform.json" "SHA256SUMS-$platform"; echo '```'; } >> "$GITHUB_STEP_SUMMARY"
