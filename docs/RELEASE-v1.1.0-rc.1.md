# Release candidate v1.1.0-rc.1 (NOT deployed, NOT a release)

| Field | Value |
|---|---|
| Commit | `b5a5aeb577cab4d395dad0a91453e0e3d26a20a4` (branch `dev/transport-upgrade`, local tag `v1.1.0-rc.1`, not pushed) |
| Artifact | `paqetiyoos-linux-amd64`, kept on Homelab at `~/paqet-rc/v1.1.0-rc.1/` (not committed to git) |
| SHA-256 | `318704b781f858d7855ca8fc487a252b9f3a04933c38c13510a2070e680854de` |
| Toolchain | go1.27.5 linux/amd64, `CGO_ENABLED=1`, libpcap from the lab image |
| Build | `go build -trimpath -ldflags "-s -w -X paqet/cmd/version.Version=v1.1.0-rc.1 -X paqet/cmd/version.GitCommit=<commit> -X paqet/cmd/version.GitTag=v1.1.0-rc.1 -X paqet/cmd/version.BuildTime=<commit date>" ./cmd` from `git archive HEAD`, `GOFLAGS=-buildvcs=false` |
| Reproducibility | Built twice from the same archive in two different directories: identical SHA-256 |
| Dependencies | `go version -m` lists the module versions (gopacket v1.8.0, kcp-go and smux via go.mod); no new modules vs master other than those already in go.mod |
| Compare: live DE1 binary | v1.0.0-alpha.21, sha256 `edb5d928443b3d47e5c7c86ae394dbac117826e7ddb7c27355fbd2cdd9ee1791`, commit 4b81ce0 |

## Gates (what actually ran)
| Gate | Status | Evidence |
|---|---|---|
| gofmt, go vet | pass | Homelab container, tree of the RC commit |
| `go test -race ./...` | pass (all packages with tests) | same run |
| Fuzz `FuzzRead` (protocol), 60 s | pass: 2.2M execs, no crash | Homelab container; the CI job (30 s) has not run on GitHub |
| govulncheck v1.10.0 | pass: no vulnerabilities found (go1.27.5, module deps of the RC commit) | Homelab container |
| GitHub Actions workflow | NOT run (nothing pushed) | `.github/workflows/ci.yml` |
| Compatibility with old server/client, replay guard, connect_ack | pass | report 2.4, 2.11 |
| Security tests | pass | `docs/SECURITY.md`, report 2.5 |
| DE1-equivalent run | pass for the new binary | report 2.7 |
| Reliability scenarios | pass with one unexplained cell, single runs | report 2.10 |
| Dashboard/alerts vs live scrape; promtool | pass | report checklist |
| Alloc/mutex profiles, AF_PACKET, FEC | NOT done | report checklist |

Remaining open gates: the Github Actions run, alloc/mutex profiles, AF_PACKET and FEC evaluation. The soak was **early terminated by the owner at 9.04 h of 72 h** (NOT PASSED; evidence in `docs/bench/2026-12-09/soak-early-termination/`). This RC is a candidate for the lab soak only; it is not approved for deployment.

## Behaviour changes vs v1.0.0-alpha.21
- ENOBUFS from `pcap_sendpacket` is treated as loss with bounded backoff (previously fatal, which the DE1-equivalent lab reproduced as stream failures).
- Client default windows: sndwnd 128 -> 1024, rcvwnd 512 -> 1024. Server defaults unchanged. A config that sets windows explicitly (as production's does) is unaffected.
- Opt-in only, off by default: `kcp.replay_guard`, `kcp.autownd_mbps`, `network.pace_mbps`, `connect_ack`, `block: aes-128-gcm` (GCM is not wire compatible with `aes`; both ends must change together).
- New: Prometheus process/server/session metrics (metrics listener opt-in as before).
