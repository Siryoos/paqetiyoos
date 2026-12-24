#!/usr/bin/env bash
# Create the out-of-band Kubernetes Secrets required by the paqet chart.
# Values are generated here, never printed and never stored in Git. Existing
# Secrets are never overwritten.
#
# Usage: KUBE_CONTEXT=<context> [NAMESPACE=packetuse] [CLIENT_ACCOUNT=staging-account-a] \
#        ./deploy/kubernetes/packetuse/create-secrets.sh
#
# With OUTPUT_DIR=<dir> it only writes one directory per Secret there and does
# not contact a cluster (used by deploy/helm/check-config.py).
set -euo pipefail
umask 077

NAMESPACE="${NAMESPACE:-packetuse}"
SERVER_SECRET="${SERVER_SECRET:-paqet-server-secrets}"
CLIENT_SECRET="${CLIENT_SECRET:-paqet-client-secrets}"
TLS_SECRET="${TLS_SECRET:-paqet-transport-tls}"
NODE_API_SECRET="${NODE_API_SECRET:-paqet-node-api}"
NODE_API_SERVICE="${NODE_API_SERVICE:-paqet-server-node-api}"
CLIENT_ACCOUNT="${CLIENT_ACCOUNT:-staging-account-a}"
secrets=("$SERVER_SECRET" "$CLIENT_SECRET" "$TLS_SECRET" "$NODE_API_SECRET")

if [ -n "${OUTPUT_DIR:-}" ]; then
  OUT="$OUTPUT_DIR"
else
  : "${KUBE_CONTEXT:?set KUBE_CONTEXT explicitly}"
  kc=(kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE")
  "${kc[@]}" get namespace "$NAMESPACE" -o name >/dev/null
  for s in "${secrets[@]}"; do
    if [ -n "$("${kc[@]}" get secret "$s" --ignore-not-found -o name)" ]; then
      echo "secret $NAMESPACE/$s already exists; refusing to overwrite" >&2
      exit 1
    fi
  done
  OUT="$(mktemp -d)"
  trap 'rm -rf "$OUT"' EXIT
fi
for s in "${secrets[@]}"; do mkdir -p "$OUT/$s"; done

self_signed() { # <dir> <dns name>
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
    -subj "/CN=paqet" -addext "subjectAltName=DNS:$2" \
    -keyout "$1/tls.key" -out "$1/tls.crt" 2>/dev/null
}

# 48 random bytes, 64 characters; the strict profile requires >= 32.
openssl rand -base64 48 | tr -d '\n' > "$OUT/$SERVER_SECRET/kcp-key"
[ "$(wc -c < "$OUT/$SERVER_SECRET/kcp-key")" -eq 64 ] || { echo "key generation failed" >&2; exit 1; }
cp "$OUT/$SERVER_SECRET/kcp-key" "$OUT/$CLIENT_SECRET/kcp-key"
# The server never needs this token: accounts are pushed as hashes.
openssl rand -hex 32 > "$OUT/$CLIENT_SECRET/acct-$CLIENT_ACCOUNT.token"

self_signed "$OUT/$TLS_SECRET" paqet-transport
# The client's pin of the server key: public, stored with the client Secret.
openssl x509 -in "$OUT/$TLS_SECRET/tls.crt" -noout -pubkey |
  openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1 > "$OUT/$CLIENT_SECRET/server-spki"

self_signed "$OUT/$NODE_API_SECRET" "$NODE_API_SERVICE.$NAMESPACE.svc"
openssl rand -hex 32 > "$OUT/$NODE_API_SECRET/token"

[ -z "${OUTPUT_DIR:-}" ] || exit 0
# `create`, not `apply`: apply would copy the values into an annotation.
"${kc[@]}" create secret generic "$SERVER_SECRET" --from-file="$OUT/$SERVER_SECRET"
"${kc[@]}" create secret generic "$CLIENT_SECRET" --from-file="$OUT/$CLIENT_SECRET"
"${kc[@]}" create secret tls "$TLS_SECRET" --cert="$OUT/$TLS_SECRET/tls.crt" --key="$OUT/$TLS_SECRET/tls.key"
"${kc[@]}" create secret generic "$NODE_API_SECRET" --from-file="$OUT/$NODE_API_SECRET"
