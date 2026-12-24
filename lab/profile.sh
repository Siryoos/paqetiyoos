#!/usr/bin/env bash
# profile.sh <tag> : run a saturating transfer (dir from DIR, default down) and capture 20s CPU profiles of the real
# client and server under identical conditions. Runs inside the lab container (netns mode). Outputs in $OUT/prof-<tag>-*.
set -uo pipefail
TAG=${1:?tag}; OUT=${OUT:-/results}; DIR=${DIR:-down}
/opt/lab.sh up >/dev/null
( ip netns exec cli /opt/bin/labtool fetch -dir $DIR -size 2147483648 -conns ${CONNS_T:-2} -repeat 1 >/dev/null 2>&1 & )
sleep 4
ip netns exec cli bash -c "cd /tmp && go tool pprof -proto -output $OUT/prof-$TAG-cli.pb.gz 'http://127.0.0.1:9100/debug/pprof/profile?seconds=20'" >/dev/null 2>&1 &
ip netns exec srv bash -c "cd /tmp && go tool pprof -proto -output $OUT/prof-$TAG-srv.pb.gz 'http://127.0.0.1:9101/debug/pprof/profile?seconds=20'" >/dev/null 2>&1 &
wait %2 %3 2>/dev/null; sleep 1
for r in cli srv; do
  echo "=== $TAG $r top (cum)"; go tool pprof -top -cum -nodecount=28 $OUT/prof-$TAG-$r.pb.gz 2>/dev/null | head -40
done > $OUT/prof-$TAG.txt
/opt/lab.sh down
