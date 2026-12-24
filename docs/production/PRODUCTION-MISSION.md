# Production mission ledger (public, sanitized)

Hostnames, addresses and topology are kept in the private infrastructure
repository. This file records only work that really ran.

## Corrections to the previous ledger

- It said parallel worktrees and workstreams had been launched. They had not;
  that session made its changes sequentially in one tree.
- It said the platform integration was in progress. No line of it existed.
- Its infrastructure topology statements were wrong; corrected privately.

## Recovered

| Commit | Content | Evidence |
|---|---|---|
| e0cc0ca | accounts, strict profile, readiness | CI 51456931590 and 51456940933: gofmt, vet, `go test -race`, fuzz, govulncheck, perf gate, on the go.mod toolchain |
| 0f041ee | Dockerfile, Helm chart, manifests | rendered and schema-checked in CI; never deployed |
| 4c08aa3 | metrics, alerts, dashboard | promtool rules check in CI |
| 70b30a9 | CI gates, container workflow | container run 51456931648 |

## Defects found on recovery review

| # | Defect | Status |
|---|---|---|
| D1 | Bandwidth limit applied per session, so an account got limit x connections | open |
| D2 | `allowed_exits` not enforced on PTCP, PTCPA, PUDP | open |
| D3 | Concurrent PAUTH on one connection could swap identity and leak a session slot | open |
| D4 | SIGTERM cancelled live streams immediately; draining was ineffective | open |
| D5 | All accounts share one KCP key and tokens travel inside it: no confidentiality between customers | open |
| D6 | Accounts immutable after start: suspending one customer restarted everyone | open |
| D7 | No usage counters and no traffic allowance | open |

## Workstreams

See the agent table, updated as agents finish.

## 72-hour soak

PENDING — EXPLICITLY DEFERRED BY OWNER. The earlier 9.04 h run is not acceptance.
