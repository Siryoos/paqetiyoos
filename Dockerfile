# Builds the Paqetiyoos server/client image. paqet links libpcap through cgo, so
# both stages must use the same Alpine release (same musl and libpcap).
FROM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
RUN apk add --no-cache gcc musl-dev linux-headers libpcap-dev
WORKDIR /src
COPY go.mod go.sum ./
COPY third_party ./third_party
RUN go mod download
COPY . .
ARG VERSION=dev
ARG GIT_COMMIT=unknown
ARG GIT_TAG=unknown
ARG BUILD_TIME=unknown
RUN CGO_ENABLED=1 go build -trimpath \
        -ldflags "-s -w -X 'paqet/cmd/version.Version=${VERSION}' -X 'paqet/cmd/version.GitCommit=${GIT_COMMIT}' -X 'paqet/cmd/version.GitTag=${GIT_TAG}' -X 'paqet/cmd/version.BuildTime=${BUILD_TIME}'" \
        -o /out/paqet ./cmd \
    && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/labtool ./lab/labtool

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS runtime
# libpcap: transport. iproute2-minimal, iptables, socat: entrypoint.sh; socat is
# also the chart's metrics relay. curl: the chart's test Job. iproute2-ss: only
# lab/container_smoke.sh, which runs inside this image. The upgrade picks up fixes
# newer than the base digest; to rebuild a cached layer, bump that digest.
RUN apk upgrade --no-cache && apk add --no-cache libpcap iproute2-minimal iptables socat tini curl iproute2-ss \
    && addgroup -S -g 65532 paqet \
    && adduser -S -D -H -u 65532 -G paqet -h /nonexistent -s /sbin/nologin paqet \
    && { [ -x /usr/bin/tini ] || ln -s "$(command -v tini)" /usr/bin/tini; }
COPY --from=build --chmod=0755 /out/paqet /out/labtool /usr/local/bin/
COPY --chmod=0755 deploy/docker/entrypoint.sh /usr/local/bin/paqet-entrypoint.sh
# Fail the build, not the deployment, if a library or tool does not match.
RUN paqet version && ip -V && iptables --version && socat -V >/dev/null

# Starts this binary with the configuration the Helm chart renders. The build
# fails if the binary refuses it.
FROM runtime AS chart-check
RUN apk add --no-cache bash helm openssl python3 py3-yaml
COPY deploy /src/deploy
RUN python3 /src/deploy/helm/check-config.py && mkdir /ok

FROM runtime
# Only makes the build depend on chart-check; adds nothing to the image.
RUN --mount=type=bind,from=chart-check,source=/ok,target=/mnt true
# pcap needs an effective CAP_NET_RAW, which a non-root user does not get from
# Kubernetes; the Helm chart runs the transport container as UID 0 with every
# other capability dropped. Everything else in the image runs as this user.
USER 65532:65532
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/paqet-entrypoint.sh"]
CMD ["run", "-c", "/etc/paqet/config.yaml"]
