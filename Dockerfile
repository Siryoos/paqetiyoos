# syntax=docker/dockerfile:1.7
# Multi-stage build for the Paqetiyoos server/client image.
# The runtime image keeps only libpcap and helper tools needed for packet
# transport, the optional loopback->pod metrics relay, and health probes.
FROM golang:1.27-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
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

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 ca-certificates iproute2 iptables iputils-ping socat tini curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 65532 --home-dir /nonexistent --shell /usr/sbin/nologin paqet
COPY --from=build /out/paqet /usr/local/bin/paqet
COPY --from=build /out/labtool /usr/local/bin/labtool
COPY deploy/docker/entrypoint.sh /usr/local/bin/paqet-entrypoint.sh
RUN chmod 0755 /usr/local/bin/paqet /usr/local/bin/labtool /usr/local/bin/paqet-entrypoint.sh
# pcap needs an effective CAP_NET_RAW, which a non-root user does not get from
# Kubernetes; the Helm chart runs the transport container as UID 0 with every
# other capability dropped. Everything else in the image runs as this user.
USER 65532:65532
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/paqet-entrypoint.sh"]
CMD ["run", "-c", "/etc/paqet/config.yaml"]
