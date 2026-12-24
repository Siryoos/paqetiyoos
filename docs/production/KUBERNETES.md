# Kubernetes

Chart: `deploy/helm/paqet`. Staging environment: `deploy/kubernetes/packetuse`.

## Status (2026-12-24)

**The tunnel has not run on Kubernetes.** The staging namespace enforces Pod
Security `baseline`, which rejects NET_RAW, and the transport cannot open its
packet socket without it. What did run is listed under [Results](#results).

## Design

| Topic | Choice |
|---|---|
| Image | `ghcr.io/siryoos/paqet`, public, pinned by digest |
| Server | one replica, `Recreate`: an account lives on exactly one node instance |
| Service | headless; raw frames bypass the kernel TCP stack and cannot use a virtual IP |
| Endpoints | ClusterIP or headless only; quota forbids NodePort and LoadBalancer |
| Privileges | drop ALL, seccomp RuntimeDefault, read-only root, no escalation, no API token. NET_RAW on the transport container only |
| Drain | server drains up to 10 s after SIGTERM; grace period is `drainSeconds` + 10 |
| Client recovery | the server name is resolved once at start, so a client that stays not-ready for 60 s is restarted by its liveness probe |
| Metrics | loopback-only in strict mode; a socat sidecar relays them |
| PDB | `maxUnavailable: 1`; with one replica `minAvailable: 1` would block node drains |
| Quota | 2 CPU, 2 GiB, no GPU |

TLS is always on: the strict profile refuses to start without it. The server
reads its certificate from the `paqet-transport-tls` Secret, and the client reads
the pin of that key from its own Secret (`server-spki`), or from
`transportTLS.serverSPKISHA256`.

Runtime accounts and the node API are on by default (`NODE-API.md`). Account state
is on a PVC, kept on uninstall because it holds billing counters; staging uses an
`emptyDir`, so every pod replacement starts a new epoch. A client cannot connect
until its account has been created. In staging the test Job does that.

**The digest in `values.yaml` is still the old image**, which predates all of this
and cannot start (see below). Replace it with the first published image that
contains this chart.

## Configuration check

Rendering does not catch a configuration that the binary rejects. The image build
runs `deploy/helm/check-config.py` (Dockerfile stage `chart-check`): it starts the
binary with the rendered default and staging configuration, checks readiness, the
node API and account provisioning, and requires a refusal when TLS is removed. The
build fails otherwise.

## Pod Security and NET_RAW

`baseline` and `restricted` both reject the transport pods:

    violates PodSecurity "baseline:latest": non-default capabilities (container
    "paqet" must not include "NET_RAW" in securityContext.capabilities.add)

There is no setting inside the chart that avoids this. Running the tunnel needs
a decision by the owner to let this one namespace enforce `privileged`, which
also removes the baseline protections (hostPath, hostNetwork, privileged) for
anyone who can create pods there. The `baseline` label comes from this
repository's own `namespace.yaml`, so the decision is one label. It has not been
requested or applied.

UID 0 is deliberate. Kubernetes does not set ambient capabilities: measured in
the cluster, a UID 65532 container with one added capability had `CapEff` 0,
while UID 0 with the same settings had exactly that one capability.

## NetworkPolicy

**Not enforced in the staging cluster** (flannel without a policy controller).
Proven by probe: with a deny-all ingress and egress policy selecting both ends,
all 6 connections and both checksum transfers still succeeded, on the same node
and across nodes, exactly as before the policy.

Consequences:

- Any pod in that cluster can reach the health, metrics, node API and raw ports.
  The node API is protected only by TLS and its bearer token; metrics and health
  have no protection, so they must never contain customer data.
- Nothing outside the server process stops it from proxying to other pods. The
  staging values deny every public range in the server, but private ranges
  remain reachable for anyone holding an account token.
- Do not run customer traffic there without a CNI that enforces policy.

## Not yet known

Whether raw frames survive the pod network. The pod kernel answers unknown TCP
segments with RST, and the node's connection tracking may classify the frames as
INVALID and drop them. `podLocalIptables` (adds NET_ADMIN) handles only the first.

## Results

Synthetic, on 2026-12-24, with the previous chart version and image digest
`sha256:1bd32ba3...`; only pods without NET_RAW.

| Check | Result |
|---|---|
| Anonymous image pull | 14.4 s |
| Test server first rollout | 17.4 s |
| Direct transfer, 2 x 32 MiB each way, sha256 verified | 4 of 4 ok, twice. Pod to pod, **not through the tunnel** |
| Forced pod kill, to Ready | 1.5 s |
| Graceful pod delete, to Ready | 3.5 s |
| Manifest update / `kubectl rollout undo` | 2.0 s / 1.4 s |
| Quota refuses GPU and NodePort | yes |
| Server config rendered in a pod, strict validation | passed, then stopped at the packet socket: permission denied |
| Server and client pods | rejected by Pod Security |
| `helm upgrade`, `helm rollback` | not run: cluster policy refuses Helm release Secrets |
| Server drain, client recovery, metrics scrape, node API, TLS, PVC | not run |

All timings are for the test server, not for paqet.

The pinned image's own entrypoint cannot determine the gateway MAC and always
exits: it reads the wrong column of `ip neigh` (confirmed with the image's own
tools). The fix is in `deploy/docker/entrypoint.sh`; the run above mounted it.

## Before the tunnel can be tested

1. Publish an image from this revision, and set `image.digest`.
2. Owner decision on the Pod Security label.
3. Create new Secrets, install, then run the test Job in `tunnel` mode.
