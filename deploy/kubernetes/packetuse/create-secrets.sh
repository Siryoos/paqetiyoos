#!/usr/bin/env bash
# Create the out-of-band Kubernetes Secrets required by the paqet chart.
# Values are generated here, never printed and never stored in Git. Existing
# Secrets are never overwritten.
#
# Usage: KUBE_CONTEXT=<context> [NAMESPACE=packetuse] \
#        [ACCOUNTS="staging-account-a staging-account-b"] [CLIENT_ACCOUNT=staging-account-a] \
#        [WITH_TRANSPORT_TLS=1] [WITH_NODE_API=1] \
#        ./deploy/kubernetes/packetuse/create-secrets.sh
#
# WITH_TRANSPORT_TLS=1  also create paqet-transport-tls and print its SPKI pin
#                       (public) for transportTLS.serverSPKISHA256.
# WITH_NODE_API=1       also create paqet-node-api (certificate + bearer token).
set -euo pipefail
umask 077

: "${KUBE_CONTEXT:?set KUBE_CONTEXT explicitly}"
NAMESPACE="${NAMESPACE:-packetuse}"
SERVER_SECRET="${SERVER_SECRET:-paqet-server-secrets}"
CLIENT_SECRET="${CLIENT_SECRET:-paqet-client-secrets}"
TLS_SECRET="${TLS_SECRET:-paqet-transport-tls}"
NODE_API_SECRET="${NODE_API_SECRET:-paqet-node-api}"
NODE_API_SERVICE="${NODE_API_SERVICE:-paqet-server-node-api}"
ACCOUNTS="${ACCOUNTS:-staging-account-a}"
CLIENT_ACCOUNT="${CLIENT_ACCOUNT:-staging-account-a}"

case " $ACCOUNTS " in
  *" $CLIENT_ACCOUNT "*) ;;
  *) echo "CLIENT_ACCOUNT $CLIENT_ACCOUNT is not in ACCOUNTS" >&2; exit 1 ;;
esac

kc=(kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE")
"${kc[@]}" get namespace "$NAMESPACE" -o name >/dev/null

wanted=("$SERVER_SECRET" "$CLIENT_SECRET")
[ "${WITH_TRANSPORT_TLS:-0}" = 1 ] && wanted+=("$TLS_SECRET")
[ "${WITH_NODE_API:-0}" = 1 ] && wanted+=("$NODE_API_SECRET")
for s in "${wanted[@]}"; do
  if [ -n "$("${kc[@]}" get secret "$s" --ignore-not-found -o name)" ]; then
    echo "secret $NAMESPACE/$s already exists; refusing to overwrite" >&2
    exit 1
  fi
done

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir "$TMP/server" "$TMP/client" "$TMP/tls" "$TMP/api"

# 48 random bytes, 64 characters; the strict profile requires >= 32.
openssl rand -base64 48 | tr -d '\n' > "$TMP/server/kcp-key"
[ "$(wc -c < "$TMP/server/kcp-key")" -eq 64 ] || { echo "key generation failed" >&2; exit 1; }
cp "$TMP/server/kcp-key" "$TMP/client/kcp-key"
for id in $ACCOUNTS; do
  openssl rand -hex 32 > "$TMP/server/acct-$id.token"
done
# The client only ever receives its own token.
cp "$TMP/server/acct-$CLIENT_ACCOUNT.token" "$TMP/client/"

self_signed() { # <dir> <dns name>
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
    -subj "/CN=$2" -addext "subjectAltName=DNS:$2" \
    -keyout "$1/tls.key" -out "$1/tls.crt" 2>/dev/null
}

# `create`, not `apply`: apply would copy the values into an annotation.
"${kc[@]}" create secret generic "$SERVER_SECRET" --from-file="$TMP/server"
"${kc[@]}" create secret generic "$CLIENT_SECRET" --from-file="$TMP/client"
if [ "${WITH_TRANSPORT_TLS:-0}" = 1 ]; then
  self_signed "$TMP/tls" paqet-transport
  "${kc[@]}" create secret tls "$TLS_SECRET" --cert="$TMP/tls/tls.crt" --key="$TMP/tls/tls.key"
  echo "transport SPKI sha256: $(openssl x509 -in "$TMP/tls/tls.crt" -noout -pubkey |
    openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)"
fi
if [ "${WITH_NODE_API:-0}" = 1 ]; then
  self_signed "$TMP/api" "$NODE_API_SERVICE.$NAMESPACE.svc"
  openssl rand -hex 32 > "$TMP/api/token"
  "${kc[@]}" create secret generic "$NODE_API_SECRET" --from-file="$TMP/api"
fi
