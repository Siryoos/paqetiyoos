#!/usr/bin/env bash
# Create the out-of-band Kubernetes Secrets required by the paqet chart.
# Secrets are generated on the machine running this script and never stored in Git.
#
# Usage: NAMESPACE=packetuse CLIENT_ACCOUNT=staging-account-a \
#        ACCOUNTS="staging-account-a staging-account-b" \
#        ./deploy/kubernetes/packetuse/create-secrets.sh
set -euo pipefail

NAMESPACE="${NAMESPACE:-packetuse}"
SERVER_SECRET="${SERVER_SECRET:-paqet-server-secrets}"
CLIENT_SECRET="${CLIENT_SECRET:-paqet-client-secrets}"
CLIENT_ACCOUNT="${CLIENT_ACCOUNT:-staging-account-a}"
ACCOUNTS="${ACCOUNTS:-staging-account-a}"
CONTEXT="${KUBE_CONTEXT:-}"

kc=(kubectl)
if [ -n "$CONTEXT" ]; then
  kc+=(--context "$CONTEXT")
fi

if ! "${kc[@]}" get namespace "$NAMESPACE" >/dev/null 2>&1; then
  echo "namespace $NAMESPACE missing; apply namespace.yaml first" >&2
  exit 1
fi
if "${kc[@]}" -n "$NAMESPACE" get secret "$SERVER_SECRET" >/dev/null 2>&1; then
  echo "secret $NAMESPACE/$SERVER_SECRET already exists; refusing to overwrite" >&2
  exit 1
fi
if "${kc[@]}" -n "$NAMESPACE" get secret "$CLIENT_SECRET" >/dev/null 2>&1; then
  echo "secret $NAMESPACE/$CLIENT_SECRET already exists; refusing to overwrite" >&2
  exit 1
fi

TMP="$(mktemp -d)" && chmod 0700 "$TMP"
trap 'rm -rf "$TMP"' EXIT
umask 077

# 48 random bytes -> >=32 byte key_file requirement for the strict profile.
openssl rand -base64 48 | tr -d '\n' > "$TMP/kcp-key"
echo > "$TMP/kcp-key"
token_for() {
  local id="$1"
  # 32 random bytes hex (64 chars); matches server token_file / client token.
  openssl rand -hex 32 > "$TMP/acct-$id.token"
}

mkdir -p "$TMP/server" "$TMP/client"
cp "$TMP/kcp-key" "$TMP/server/kcp-key"
cp "$TMP/kcp-key" "$TMP/client/kcp-key"
found_client=0
for id in $ACCOUNTS; do
  token_for "$id"
  cp "$TMP/acct-$id.token" "$TMP/server/acct-$id.token"
  if [ "$id" = "$CLIENT_ACCOUNT" ]; then
    cp "$TMP/acct-$id.token" "$TMP/client/acct-$id.token"
    found_client=1
  fi
done
if [ "$found_client" -ne 1 ]; then
  echo "CLIENT_ACCOUNT $CLIENT_ACCOUNT is not in ACCOUNTS" >&2
  exit 1
fi

"${kc[@]}" -n "$NAMESPACE" create secret generic "$SERVER_SECRET" \
  --from-file="$TMP/server" --dry-run=client -o yaml | "${kc[@]}" -n "$NAMESPACE" apply -f -
"${kc[@]}" -n "$NAMESPACE" create secret generic "$CLIENT_SECRET" \
  --from-file="$TMP/client" --dry-run=client -o yaml | "${kc[@]}" -n "$NAMESPACE" apply -f -
echo "created secrets $NAMESPACE/$SERVER_SECRET and $NAMESPACE/$CLIENT_SECRET (values not displayed)"
