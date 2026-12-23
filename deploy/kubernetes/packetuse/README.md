# PacketUse Kubernetes environment

`packetuse` is a declarative, isolated logical environment for Paqetiyoos
staging and synthetic acceptance only. It is not linked to Aidin workloads,
customer traffic, or production DE1/DE2 systems.

## What is managed

| Resource | Source | Notes |
|---|---|---|
| Namespace | `namespace.yaml` | `pod-security.kubernetes.io/enforce: baseline`, labels mark synthetic-only |
| ResourceQuota, LimitRange | Helm chart | bounds CPU/memory/pods/services/secrets in the namespace |
| Server/Client Deployments | Helm chart | strict profile, non-root UID 65532, drop ALL caps + `NET_RAW` only, read-only rootfs, probes, resource limits |
| ConfigMaps | Helm chart | config templates rendered in-pod with pod IP/gateway MAC discovery |
| Secrets | out-of-band `create-secrets.sh` | never committed or templated by Helm |
| Services (headless raw + metrics/health) | Helm chart | headless service so raw KCP targets the pod IP, not a ClusterIP |
| ServiceMonitor | Helm chart | Prometheus Operator CRD in namespace `monitoring` scrapes the metrics-relay sidecar |
| NetworkPolicies | Helm chart | declarative; see flannel limitation below |
| PDB | Helm chart | enabled in staging values |
| ServiceAccount | Helm chart | no API permissions; `automountServiceAccountToken: false` |

## Install (authorized staging only)

```bash
kubectl apply -f deploy/kubernetes/packetuse/namespace.yaml
ACCOUNTS="staging-account-a" CLIENT_ACCOUNT=staging-account-a \
  ./deploy/kubernetes/packetuse/create-secrets.sh
helm upgrade --install paqet deploy/helm/paqet \
  -n packetuse -f deploy/kubernetes/packetuse/values-staging.yaml
```

No image is built or pushed automatically by this folder. CI and release
pipelines build the container image from the repository `Dockerfile`;
the chart image tag is pinned in `values-staging.yaml` (or overridden at
install time by the release coordinator).

## Guardrails and known cluster constraints

- **No cluster-wide changes**: this chart only creates namespaced objects in
  `packetuse`. It does not install operators, CRDs, CNI plugins, admission
  webhooks, or node-level firewall rules.
- **Flannel CNI**: the Aidin cluster runs Flannel without a NetworkPolicy
  controller. NetworkPolicy objects are applied declaratively for future CNI
  support and defense-in-depth, but they are **not enforced** in this cluster.
  Isolation therefore relies on namespace boundaries, quota, no external
  traffic, and application-level destination policy (`egress.deny_private`).
- **Raw packet transport**: pcap capture/injection requires `CAP_NET_RAW` in
  the pod network namespace. It does not need host networking and does not
  change node firewalls or CNI configuration. The kernel's TCP stack can emit
  RST frames for the raw port; the optional `podLocalIptables` setting adds
  `CAP_NET_ADMIN` and pod-netns-only NOTRACK/RST-drop rules (never host or
  cluster-wide). Verify compatibility with the `compat-check` job before
  enabling it; see `docs/production/KUBERNETES.md`.
- **Metrics**: strict mode keeps metrics on loopback. A `socat` sidecar baked
  into the runtime image relays `:9101 -> 127.0.0.1:9100` inside the pod so
  Prometheus can scrape without relaxing the strict profile.
- **No production traffic**: staging values set `egress.denyPrivate: false`
  only to permit synthetic traffic to an in-namespace sink during acceptance.
  Any non-synthetic deployment must restore `denyPrivate: true` and pass
  owner approval.
- **Secrets**: created out of band by `create-secrets.sh` with `openssl rand`;
  the script refuses to overwrite existing secrets and never prints values.
  Server and client use separate Secrets so the client only sees its own
  account token.
