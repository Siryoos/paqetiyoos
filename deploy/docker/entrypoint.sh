#!/bin/sh
# Paqetiyoos container entrypoint.
#
# When /etc/paqet/config.yaml.tmpl exists (Helm chart mode), it renders the
# template to $PAQET_CONFIG (default /run/paqet/config.yaml), discovering the
# pod's interface address and default-gateway MAC inside the pod network
# namespace. No cluster or host state is modified.
set -eu

TEMPLATE="${PAQET_CONFIG_TEMPLATE:-/etc/paqet/config.yaml.tmpl}"
OUT="${PAQET_CONFIG:-/run/paqet/config.yaml}"

# MAC of a neighbour on $IFACE. The column depends on the iproute2 invocation
# (`dev X` is omitted from the output when filtered on), so search for it.
neigh_mac() {
    ip -4 neigh show "$1" dev "$IFACE" 2>/dev/null |
        awk '{for (i = 1; i < NF; i++) if ($i == "lladdr") {print $(i + 1); exit}}'
}

# Optional pod-local kernel interference suppression. Runs strictly inside the
# container network namespace (never host): both sides use forged TCP frames
# on the raw port, so the pod kernel must not emit RSTs or track the flows.
if [ "${PAQET_POD_LOCAL_IPTABLES:-0}" = "1" ]; then
    PORT="${PAQET_RAW_PORT:-9999}"
    for spec in \
        "raw PREROUTING -p tcp --dport $PORT -j NOTRACK" \
        "raw PREROUTING -p tcp --sport $PORT -j NOTRACK" \
        "raw OUTPUT -p tcp --sport $PORT -j NOTRACK" \
        "raw OUTPUT -p tcp --dport $PORT -j NOTRACK" \
        "mangle OUTPUT -p tcp --sport $PORT --tcp-flags RST RST -j DROP" \
        "mangle OUTPUT -p tcp --dport $PORT --tcp-flags RST RST -j DROP"; do
        table=${spec%% *}; rest=${spec#* }
        if ! iptables -w -t "$table" -C $rest 2>/dev/null; then
            iptables -w -t "$table" -A $rest || {
                echo "paqet-entrypoint: failed to install pod-local iptables rule: $spec" >&2
                exit 1
            }
        fi
    done
fi

if [ -f "$TEMPLATE" ]; then
    IFACE="${PAQET_INTERFACE:-eth0}"
    if ! [ -d "/sys/class/net/$IFACE" ]; then
        echo "paqet-entrypoint: interface $IFACE not found" >&2
        exit 1
    fi
    POD_IP="${PAQET_POD_IP:-}"
    if [ -z "$POD_IP" ]; then
        POD_IP="$(ip -4 -o addr show dev "$IFACE" | awk '{print $4}' | cut -d/ -f1 | head -n1)"
    fi
    if [ -z "$POD_IP" ]; then
        echo "paqet-entrypoint: no IPv4 address on $IFACE" >&2
        exit 1
    fi
    ROUTER_MAC="${PAQET_ROUTER_MAC:-}"
    if [ -z "$ROUTER_MAC" ]; then
        GW="$(ip -4 route show default dev "$IFACE" 2>/dev/null | awk '{print $3; exit}')"
        if [ -n "$GW" ]; then
            # Resolve the gateway MAC inside the pod netns. ARP may need a probe.
            ROUTER_MAC="$(neigh_mac "$GW")"
            if [ -z "$ROUTER_MAC" ]; then
                # Any packet to the gateway triggers ARP; the reply does not matter.
                # Not ping: it has file capabilities and cannot be executed when
                # NET_RAW is not granted.
                timeout 2 socat -u /dev/null "TCP4:$GW:9,connect-timeout=1" >/dev/null 2>&1 || true
                ROUTER_MAC="$(neigh_mac "$GW")"
            fi
        fi
    fi
    if ! printf '%s' "$ROUTER_MAC" | grep -Eq '^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$'; then
        echo "paqet-entrypoint: could not determine gateway MAC on $IFACE (set PAQET_ROUTER_MAC)" >&2
        exit 1
    fi
    # Server public key pins (1 or 2) from a file, as a YAML list body.
    SPKI=""
    if [ -n "${PAQET_SERVER_SPKI_FILE:-}" ]; then
        for pin in $(cat "$PAQET_SERVER_SPKI_FILE"); do
            if ! printf '%s' "$pin" | grep -Eq '^[0-9a-f]{64}$'; then
                echo "paqet-entrypoint: $PAQET_SERVER_SPKI_FILE must contain sha256 hex pins" >&2
                exit 1
            fi
            SPKI="${SPKI:+$SPKI, }\"$pin\""
        done
    fi
    mkdir -p "$(dirname "$OUT")"
    # Values are validated IPv4/MAC/interface/hex strings; use awk for literal replacement.
    awk -v ip="$POD_IP" -v mac="$ROUTER_MAC" -v iface="$IFACE" -v spki="$SPKI" '
        {
            gsub(/__POD_IP__/, ip)
            gsub(/__ROUTER_MAC__/, mac)
            gsub(/__INTERFACE__/, iface)
            gsub(/__SERVER_SPKI_SHA256__/, spki)
            print
        }' "$TEMPLATE" > "$OUT"
    chmod 0600 "$OUT"
    # Redirect the config argument to the rendered file.
    set -- run -c "$OUT"
    exec /usr/local/bin/paqet "$@"
fi

exec /usr/local/bin/paqet "$@"
