#!/usr/bin/env bash
# rebuild.sh <tag>: ship the current tree (+ baseline master 625b549) to Homelab's builder and (re)create the lab container.
set -euo pipefail
TAG=${1:?tag}; ROOT=$(git rev-parse --show-toplevel); S=${TMPDIR:-/tmp}/paqet-ctx; rm -rf $S; mkdir -p $S/new $S/base
git -C $ROOT archive ${BASE_REF:-625b549} | tar -x -C $S/base
rsync -a --exclude .git --exclude graft --exclude .rtk --exclude '*.test' $ROOT/ $S/new/
cp $ROOT/lab/Dockerfile $S/Dockerfile
(cd $S && docker buildx build --builder remote-builder --load -t paqet-lab:$TAG . 2>&1 | grep -E "ERROR|DONE" | tail -2)
