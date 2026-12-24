#!/usr/bin/env bash
# Prepares a disposable Ubuntu machine (hosted CI runner) for the network lab and proves that every kernel
# feature the lab relies on really works, so that a missing module can never look like a product result.
# usage: sudo lab/setup-runner.sh [dir with prebuilt binaries]     Installs scripts to /opt and binaries to /opt/bin.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "must run as root"; exit 2; }
[ -n "${CI:-}${LAB_FORCE_SETUP:-}" ] || { echo "refusing to modify a machine that is not a CI runner (LAB_FORCE_SETUP=1 overrides)"; exit 2; }
D=$(cd "$(dirname "$0")" && pwd)
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends libpcap0.8 iproute2 iptables ethtool procps util-linux iputils-ping openssl python3 >/dev/null

NETEM_SOURCE=preinstalled
if ! modprobe sch_netem 2>/dev/null; then
  NETEM_SOURCE="linux-modules-extra-$(uname -r)"
  apt-get install -y -qq --no-install-recommends "$NETEM_SOURCE" >/dev/null
  modprobe sch_netem
fi

mkdir -p /opt/bin
install -m 0755 "$D"/*.sh "$D"/*.py /opt/
[ -z "${1:-}" ] || install -m 0755 "$1"/* /opt/bin/

cleanup() { ip netns del probe-a 2>/dev/null || true; ip netns del probe-b 2>/dev/null || true; }
trap cleanup EXIT
cleanup
ip netns add probe-a; ip netns add probe-b
ip link add pa type veth peer name pb
ip link set pa netns probe-a; ip link set pb netns probe-b
ip -n probe-a addr add 10.10.0.1/24 dev pa; ip -n probe-b addr add 10.10.0.2/24 dev pb
ip -n probe-a link set pa up; ip -n probe-b link set pb up
ip netns exec probe-a tc qdisc replace dev pa root netem delay 40ms 2ms distribution normal loss 0% limit 1000 rate 50mbit
ip netns exec probe-b tc qdisc replace dev pb root netem delay 40ms limit 1000
ip netns exec probe-b iptables -t raw -A PREROUTING -p tcp --dport 9999 -j NOTRACK
ip netns exec probe-b iptables -t mangle -A OUTPUT -p tcp --sport 9999 --tcp-flags RST RST -j DROP
rtt=$(ip netns exec probe-a ping -c 10 -i 0.2 -q 10.10.0.2 | awk -F/ '/^rtt/{print $5}')
awk -v r="$rtt" 'BEGIN{exit !(r > 70 && r < 95)}' || { echo "netem delay not effective: ping RTT $rtt ms, expected about 80"; exit 1; }
ip netns exec probe-a tc qdisc replace dev pa root netem loss 100%
if ip netns exec probe-a ping -c 3 -i 0.2 -W 1 -q 10.10.0.2 >/dev/null; then echo "netem loss not effective"; exit 1; fi
echo "lab prerequisites ok: kernel $(uname -r), $(nproc) CPUs, netem from ${NETEM_SOURCE}, ping RTT ${rtt} ms for an 80 ms setting"
