# External review guide

Branch `dev/transport-upgrade` (base `master`). Two distinct things are in this branch; see `docs/RELEASE-v1.2.0-canary.1.md` for exactly which commit is which.

1. **Transport upgrade** (RC line, `review/v1.1.0-rc.1`): `docs/UPGRADE-REPORT.md` is the living, evidence-linked report; raw data in `docs/bench/`.
2. **Exit selection + macOS client** (canary line, `review/v1.2.0-canary.1` and later): `docs/EXITS.md`, `docs/MACOS.md`, `macos/`.

## Please scrutinise
- **Egress policy** (`internal/server/egress.go`): SSRF boundaries (loopback/RFC1918/CGNAT/link-local, DNS-rebinding re-check in the dialer `Control` hook, hostname screening, stream cap), SOCKS5 upstream handshake, `auto` failover state.
- **Protocol** (`internal/protocol`): new `PTCPX/PEXITS/PEXITL` parsing bounds; fuzz coverage (`FuzzRead` exists for older types; extend it).
- **Control socket / SOCKS override** (`internal/control`, `internal/socks`): unix 0600, loopback-only override, no global state change.
- **macOS root helper** (`macos/helper`): IPC is a unix socket (mode 0600, owner = installing user; no network listener), all inputs validated (`config.go`, `Settings.validate`), no shell string interpolation (argv exec only), key stored root-0600 and never returned by the API, `pf` rules confined to anchor `com.apple/paqetiyoos`, crash-safe cleanup (`recoverState`). Known gap: peer-credential checks on the socket rely on filesystem permissions only.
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
- 72 h soak of the RC: **running, not passed.** At the last check the harness already flagged `client goroutines trend 0.52/h exceeds 0.5/h` (early, short window; may be noise, may be a slow leak; unresolved).
- macOS canary: unit/e2e/config-validated; first end-to-end connection and the root-level behaviours (utun, pf kill switch, DNS/IPv6 on the live system, sleep/wake, Wi-Fi change) were **not yet verified** when this review package was cut.
- GitHub CI: see the draft PR checks.
- Open: AF_PACKET/sendmmsg (deferred with data), FEC (see report), the slow-link 2 MiB cell (timeout explains most failures; one early failure at 14 s is unexplained).
