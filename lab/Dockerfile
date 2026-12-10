# Network laboratory image: builds the baseline (original master) and current tree,
# plus the labtool load generator, and carries the netns/tc tooling.
FROM golang:1.27-bookworm
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
    libpcap-dev tcpdump bc iproute2 iptables ethtool procps util-linux python3 ca-certificates linux-perf strace wireguard-tools iputils-ping 2>&1 | tail -1 || true
COPY base /src/base
COPY prod /src/prod
COPY new  /src/new
ENV CGO_ENABLED=1 GOFLAGS=-mod=mod
RUN cd /src/base && go build -trimpath -o /opt/bin/paqet-base ./cmd \
 && cd /src/prod && go build -trimpath -o /opt/bin/paqet-prod ./cmd \
 && cd /src/new  && go build -trimpath -o /opt/bin/paqet-new ./cmd \
 && go build -trimpath -o /opt/bin/labtool ./lab/labtool
COPY new/lab/*.sh new/lab/*.py /opt/
RUN chmod +x /opt/*.sh
WORKDIR /src/new
