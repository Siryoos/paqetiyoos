#!/bin/sh
# Static Linux build. Runs inside a pinned muslcc cross-compiler image, called by build-binaries.yml with /src = repository,
# /deps = verified Go and libpcap tarballs, /out = output directory. Expects GOARCH, HOST_TRIPLE, NAME, LDFLAGS_X.
set -eu
apk add --no-cache -q flex bison linux-headers make
tar -C /usr/local -xzf /deps/go.tar.gz
export PATH="$PATH:/usr/local/go/bin" GOTOOLCHAIN=local GOFLAGS=-buildvcs=false HOME=/tmp GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomod
mkdir /tmp/pcap; tar -C /tmp/pcap --strip-components=1 -xzf /deps/libpcap.tar.gz
cd /tmp/pcap
# shellcheck disable=SC2086 # empty for the native target
./configure ${HOST_TRIPLE:+--host=$HOST_TRIPLE} --prefix=/opt/libpcap --disable-shared --disable-dbus --disable-bluetooth --disable-usb --with-pcap=linux >/dev/null
make -j"$(nproc)" >/dev/null; make install >/dev/null
cd /src
export CGO_ENABLED=1 GOOS=linux CC=gcc CGO_CFLAGS=-I/opt/libpcap/include CGO_LDFLAGS="-L/opt/libpcap/lib -lpcap"
case "$GOARCH" in
  arm) export GOARM=7; GCFLAGS=all=-l=4 ;;
  mips | mipsle) export GOMIPS=softfloat; GCFLAGS="" ;;
  mips64 | mips64le) export GOMIPS64=hardfloat; GCFLAGS="" ;;
  *) GCFLAGS=all=-l=4 ;;
esac
go build -trimpath -gcflags "$GCFLAGS" -ldflags "-s -w -buildid= -linkmode external -extldflags '-static' $LDFLAGS_X" -o "/out/$NAME" ./cmd
