#!/usr/bin/env bash
# profile2.sh <tag>: allocation, mutex and block profiles of the real client/server under a saturating transfer.
# Same conditions as profile.sh (netns lab). Run only on cores outside any soak.
set -uo pipefail
TAG=${1:?tag}; OUT=${OUT:-/results}; DIR=${DIR:-down}
/opt/lab.sh up >/dev/null
( ip netns exec cli /opt/bin/labtool fetch -dir $DIR -size 2147483648 -conns ${CONNS_T:-2} -repeat 1 >/dev/null 2>&1 & )
sleep 8
for r in cli srv; do
  port=9100; ns=cli; [ $r = srv ] && { port=9101; ns=srv; }
  for k in allocs mutex block; do
    ip netns exec $ns bash -c "cd /tmp && go tool pprof -proto -output $OUT/prof2-$TAG-$r-$k.pb.gz 'http://127.0.0.1:$port/debug/pprof/$k'" >/dev/null 2>&1
  done
done
sleep 20
for r in cli srv; do
  echo "=== $TAG $r allocs (alloc_space)"; go tool pprof -sample_index=alloc_space -top -nodecount=14 $OUT/prof2-$TAG-$r-allocs.pb.gz 2>/dev/null | head -24
  echo "=== $TAG $r mutex (delay)"; go tool pprof -top -nodecount=10 $OUT/prof2-$TAG-$r-mutex.pb.gz 2>/dev/null | head -18
  echo "=== $TAG $r block (delay)"; go tool pprof -top -nodecount=10 $OUT/prof2-$TAG-$r-block.pb.gz 2>/dev/null | head -18
done > $OUT/prof2-$TAG.txt
/opt/lab.sh down
