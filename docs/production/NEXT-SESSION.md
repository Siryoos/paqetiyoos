# Continuation state — 2026-12-24

## Current commits

| Repository | Branch | Head | Notes |
|---|---|---|---|
| paqetiyoos | `dev/rc-1.3.0-rc.2` | `ffdac1d` | integration of client, core, deps, k8s, ci; CI green |
| paqetiyoos | `dev/client` | 9818f6f | recovered client work |
| paqetiyoos | `dev/core` | 11f4698 | slow-link experiment branch; stricter test fails |
| paqetiyoos | `dev/k8s` | c83f494 | Helm, container runtime |
| paqetiyoos | `dev/deps` | 48abce9 | go1.27.5, x/net v0.64.0 |
| paqetiyoos | `dev/ci` | 48b5f26 | packaging/RC/soak workflows |
| vpn-platform | `feat/paqet-provider` | 3bff359 | backend provider |
| vpn-platform | `feat/paqet-provider-ui` | 89d1809 | admin/reseller/org/customer UI; pushed |

Integration commits after merge: `4aac53e` (client lock + lab refusal semantics),
`c5bec3d` (gofmt), `ffdac1d` (adaptive slow-link test records evidence).

## Worktrees

- `/home/siryoos/Documents/Documents/paqetiyoos` (dev/transport-upgrade)
- `/home/siryoos/Documents/Documents/paqet-wt/{core,client,deps,k8s,ci,rc}` (rc is integration)
- `/home/siryoos/Documents/Documents/paqet-wt/platform` (feat/paqet-provider, clean)
- `/home/siryoos/Documents/Documents/paqet-wt/platform-ui` (feat/paqet-provider-ui, clean after commit)
- vpn-platform main working tree has unrelated local edits (` .gitignore`, untracked notes); untouched.

## Active remote jobs

- Release candidate `v1.3.0-rc.2`: run 51548772580 (workflow_dispatch on `dev/rc-1.3.0-rc.2`).
  Linux (7 arches) and Windows artifacts built and were attested for commit `ffdac1d`;
  `SHA256SUMS-linux` verified locally, MANIFEST has no missing entry for those platforms.
  The hosted macOS job (`build / darwin`) is still queued; the bundle step waits on it.
  No tag or GitHub release was created.
- Lab matrix for `ffdac1d`: run 51547195923, success (smoke set, 15m46s).
- Lab matrix reference (earlier commit `9bc3565`): run 51543732725, success.
- vpn-platform pipeline 3242665102 on `feat/paqet-provider`: all jobs pending, private runner offline.

## Completed tests (evidence)

- CI run 51547195828 on `ffdac1d`: lint, test (race+fuzz), windows, build (reproducible+SBOM),
  dependencies (govulncheck+grype), deploy-artifacts (helm/prometheus/kubeconform),
  secrets, interop, lab-binaries, perf-gate: all success.
- Lab acceptance run 51547195797: 43 PASS, 0 FAIL on raw packet path.
- Container run 51547195760: image built, tunnel smoke 13/13 PASS (both raw and iptables
  modes), vulnerability gate (High/Critical with fix) empty.
- Lab matrix run 51543732725: success (smoke set). Summary:
  - base-100m: base 91, prev 89.9, new 89.8 Mbit/s
  - wan-up: base 8.25, prev 46.3, new 45.9 Mbit/s
  - streams-512: base 58.1, prev 66.2, new 67.6 Mbit/s
  - accounts-10: base 0/2, prev 2/2 69.7, new 2/2 64.4 Mbit/s
  - slow-400-5-1-down-deep: base 3/3 (0.554 Mbit/s), prev 0/3, new 1/3 (0.289 Mbit/s)
  - server-kill recovery: base 12.1-14.1 s, new 10.3 s

## Failed / not tested

- Deep-buffer slow link: matrix run 51610980672 shows the cause is the data one session keeps
  queued. 128 segments passed 8/8, the default 1024 passed 4/8, master 5/8, 1.0.0 0/8. A fixed 128 costs
  about 9 times the throughput at 500 Mbit/s and 5 times at 100 ms / 100 Mbit/s, so it cannot be the default.
  Run 51613822503: `adaptive_sndwnd` passed 8/8 down but 7/8 up (one upload moved no data), and probes
  still waited up to 26 s in some runs. It costs 1-2% on fast paths. Still open: it stays opt-in and off.
  For a client on such a link set `sndwnd` and `rcvwnd` to 128 on both ends; that passed 16/16 down and 8/8 up.
- vpn-platform backend, UI, migrations and ten-account acceptance: NOT TESTED (runner offline).
- Windows runtime: NOT TESTED (cross-compile and vet pass).
- macOS runtime and signing: NOT TESTED.
- Kubernetes deployment of the raw transport: BLOCKED by Pod Security/network policy as recorded.

## External blockers

- The private runner of the platform repository is offline; details are in that repository.
  No shared runner enabled. Do not weaken SSH/firewall or enable public runners without owner approval.
- Hosted macOS runner for release candidate is slow/unavailable; job cancelled twice.
- Owner decisions still needed: dedicated production host sizing, pricing policy confirmation, enabling platform CI alternative.

## Next actions

1. Check release-candidate run 51548772580. If macOS still fails, record the artifact manifest
   as incomplete; do not create a stable tag or release.
2. When an authorized private runner is available: run `feat/paqet-provider` pipeline,
   fix compile/test failures, then run `feat/paqet-provider-ui`, then the ten-account acceptance.
3. Investigate the deep-buffer slow-link regression with the matrix `window` set before changing
   defaults.
4. Add macOS/Windows runtime acceptance on real hosts when available.
5. Do not repeat the 72-hour soak; it stays deferred by owner.
