# External review guide

Branch `dev/transport-upgrade` (base `master`). Two distinct things are in this branch; see `docs/RELEASE-v1.2.0-canary.1.md` for exactly which commit is which.

1. **Transport upgrade** (RC line, `review/v1.1.0-rc.1`): `docs/UPGRADE-REPORT.md` is the living, evidence-linked report; raw data in `docs/bench/`.
2. **Exit selection + macOS client** (canary line, `review/v1.2.0-canary.1` and later): `docs/EXITS.md`, `docs/MACOS.md`, `macos/`.

## Please scrutinise
- **Egress policy** (`internal/server/egress.go`): SSRF boundaries (loopback/RFC1918/CGNAT/link-local, DNS-rebinding re-check in the dialer `Control` hook, hostname screening, stream cap), SOCKS5 upstream handshake, `auto` failover state.
- **Protocol** (`internal/protocol`): new `PTCPX/PEXITS/PEXITL` parsing bounds; fuzz coverage (`FuzzRead` exists for older types; extend it).
- **Control socket / SOCKS override** (`internal/control`, `internal/socks`): unix 0600, loopback-only override, no global state change.
- **macOS root helper** (`macos/helper`): IPC is a unix socket (mode 0600, owner = installing user; no network listener) and the kernel-reported peer uid is checked with `LOCAL_PEERCRED` (`peercred_darwin.go`), so filesystem permissions are not the only authentication. All inputs validated (`config.go`, `Settings.validate`), no shell string interpolation (argv exec only), key stored root-0600 and never returned by the API, `pf` rules confined to anchor `com.apple/paqetiyoos`, crash-safe cleanup (`recoverState`) that kills only recorded children (pid + verified executable path) and releases only our own pf token. The kill switch passes only the dedicated `_paqetiyoos` group, never `user 0`. The installer validates payload ownership/permissions and checksums and never executes a user-writable binary as root.
- **Routing policy** (`macos/helper/singbox.go`): rule order, UDP reject, IPv6 reject, DNS hijack, split DNS.
- **Performance claims**: methodology and raw data in `docs/bench/`; negative results are recorded (PGO, pacing, 2048 windows).

## Reproduce
```bash
go vet ./... && go test -race ./...                   # needs libpcap headers
SINGBOX=<sing-box 1.14.8> RULES=<dir with *.srs> go test ./macos/helper   # validates generated sing-box config
bash macos/scripts/build-app.sh                       # macOS arm64 only
```
Lab (Linux, privileged container): `lab/lab.sh`, `lab/exits-e2e.sh`, `lab/soak.sh` (verdict only after the configured duration).

## Honest status
- 72 h soak of the RC: **EARLY TERMINATED BY OWNER at 9.04 h of 72 h (80 cycles) — not passed.** It is not a 72 h validation. What it did show: zero failures in cycles without injected faults, zero failed post-injection health transfers, no process deaths, stable RSS, client goroutine slope 0.012/h, and a differential pprof reproduction (28 session recoveries, 746 retransmits) with no client goroutine leak. Evidence with checksums: `docs/bench/2026-12-09/soak-early-termination/`. The soak tested `v1.1.0-rc.1`, not the macOS canary line.
- macOS canary: unit/e2e/config-validated; the first end-to-end connection from the MacBook was verified on 2026-12-09 (utun233 up, pf anchor loaded, engine and sing-box running, exit probe answered through the DE1 canary). The kill switch, DNS/IPv6 enforcement on the live system, sleep/wake and Wi-Fi change are still **not** independently verified. A connect is currently refused while another VPN holds the default route (observed `utun6`) — by design; Paqetiyoos never disconnects other VPNs.
- GitHub CI: see the draft PR checks.
- Open: AF_PACKET/sendmmsg (deferred with data), FEC (see report), the slow-link 2 MiB cell (timeout explains most failures; one early failure at 14 s is unexplained).
