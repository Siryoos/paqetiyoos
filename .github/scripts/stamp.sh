#!/usr/bin/env bash
# Prints KEY=VALUE lines for $GITHUB_ENV: the version metadata that every binary of one commit carries.
# The build time is the commit time, so that building the same commit again gives the same bytes. usage: stamp.sh VERSION
set -euo pipefail
version=${1:?version}
[[ $version =~ ^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$ ]] || { echo "invalid version" >&2; exit 1; }
commit=$(git rev-parse HEAD) epoch=$(git log -1 --format=%ct)
tag=$(git describe --tags --exact-match 2>/dev/null || echo unknown)
time=$(python3 -c 'import sys,datetime as d; print(d.datetime.fromtimestamp(int(sys.argv[1]), d.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$epoch")
p=paqet/cmd/version
echo "VERSION=$version"
echo "GIT_COMMIT=$commit"
echo "SOURCE_DATE_EPOCH=$epoch"
echo "LDFLAGS_X=-X $p.Version=$version -X $p.GitCommit=$commit -X $p.GitTag=$tag -X $p.BuildTime=$time"
