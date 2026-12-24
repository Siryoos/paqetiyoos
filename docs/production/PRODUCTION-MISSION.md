# Production mission ledger (public, sanitized)

Hostnames, addresses and topology are kept in the private infrastructure
repository. This file records only work that really ran.

## Corrections to the previous ledger

- An earlier ledger said parallel worktrees and workstreams had been launched.
  They had not; that session made its changes sequentially in one tree.
- It said the platform integration was in progress. No line of it existed then.
- Its infrastructure topology statements were wrong; corrected privately.

## Recovered worktrees and branches

| Area | Branch | Head | State |
|---|---|---|---|
| Core node, accounts, node API, client, importer | `dev/client` | 9818f6f | merged into integration |
| Slow-link experiments | `dev/core` | 11f4698 | kept; its stricter test fails (see below) |
| Kubernetes, Helm, container runtime | `dev/k8s` | c83f494 | merged |
| Security patches (`x/net`, Go 1.27.5) | `dev/deps` | 48abce9 | merged |
| CI, lab, release tooling | `dev/ci` | 48b5f26 | merged |
| Platform provider backend | `feat/paqet-provider` | 3bff359 | pushed; GitLab runner offline |
| Platform admin UI | `feat/paqet-provider-ui` | 89d1809 | pushed; not compiled or tested |

Integration branch: `dev/rc-1.3.0-rc.2`. Head at this record: `ffdac1d`.

Commit table for the recovered host recovery is in `NEXT-SESSION.md`.

## Defects from recovery review

| # | Defect | Status in `dev/rc-1.3.0-rc.2` |
|---|---|---|
| D1 | Bandwidth applied per session | fixed; `bandwidth_shaped_per_account` passes |
| D2 | `allowed_exits` not enforced on PTCP/PTCPA/PUDP | fixed; exit checks pass |
| D3 | Concurrent PAUTH could swap identity | fixed in server handle path |
| D4 | SIGTERM cancelled live streams at once | fixed; graceful close path |
| D5 | Shared KCP key, no customer confidentiality | TLS 1.3 required by strict profile |
| D6 | Accounts immutable after start | runtime accounts + node API |
| D7 | No usage counters or traffic allowance | persistent counters + quota |

## Tests that actually ran on the integration branch

| Check | Run | Result |
|---|---|---|
| CI: gofmt, vet, staticcheck, actionlint, shellcheck, module integrity | 51547195828 | pass |
| CI: unit tests with race detector, fuzz | 51547195828 | pass |
| CI: Windows cross-build and vet | 51547195828 | pass |
| CI: reproducible build, SBOM, checksums, interop | 51547195828 | pass |
| CI: vulnerabilities and dependency scan | 51547195828 | pass |
| CI: perf gate (adaptive window must not cost > 10% vs fixed) | 51547195828 | pass |
| Lab acceptance on raw packet path: accounts, TLS, quota, recovery | 51547195797 | 43 PASS, 0 FAIL |
| Container build, tunnel smoke (both network modes), vulnerability gate | 51547195760 | pass, 0 FAIL |

The 43 checks ran over the real raw-packet path with strict TLS/account
security. They include exact usage counting, bandwidth shaping per account,
stream/session limits, dynamic disable, quota enforcement, stale generation,
crash recovery and secret-free logs.

## Known defects and gaps

| Item | Status | Evidence |
|---|---|---|
| Deep-buffer slow link (400 ms, 5%, 1 Mbit/s, full queue) | open regression vs master | matrix run 51543732725: master 3/3, previous 0/3, new 1/3. Adaptive window does not reliably bound the upload queue (stalls up to 10.5 s). Kept opt-in and off by default; test records samples |
| Windows runtime | not tested | cross-compile and vet pass in CI; no Windows host ran the binary |
| `dev/core` stricter slow-link test | fails | upload stalls 6.6-10.5 s; not merged; the same measurements are recorded in the diagnostic test |
| Platform backend and UI | implemented, not verified | GitLab runner 61370687 offline; pipeline 3242665102 waiting; no local heavy build allowed |
| Ten-account commercial acceptance | not tested | needs the platform backend and UI pipeline |
| Homelab SSH | blocked | connection reset during key exchange; no bypass attempted |
| Release candidate `v1.3.0-rc.2` | dispatched | run 51548772580; macOS hosted runner queued/cancelled earlier |
| 72-hour soak | PENDING — EXPLICITLY DEFERRED BY OWNER | earlier 9.04 h run is not acceptance |

## Workstreams

| Agent role | Recovered output | Verification |
|---|---|---|
| Core integration | `dev/client` (accounts runtime, node API, session cleanup, TLS) | CI + 43-check lab acceptance |
| Client and application | importer, macOS helper, refusal/retry, recovery tests | CI + emulated tests |
| CI/CD and release | `dev/ci` + `dev/deps` (Go 1.27.5, x/net v0.64.0, packaging, RC, soak) | CI, container run |
| Infrastructure and observability | `dev/k8s` (Helm defaults, check-config, network policy, ALPINE runner) | CI deploy-artifacts |
| Platform backend | `feat/paqet-provider` (migration 01500, provisioning, metering, API, real-node test) | not verified (runner offline) |
| Platform admin UI | `feat/paqet-provider-ui` (nodes, plans, accounts for admin/reseller/org/customer) | not compiled or tested |
| Laboratory and performance | matrix smoke run, slow-link comparison | matrix 51543732725 |
| Independent review | not performed in this session | none |
