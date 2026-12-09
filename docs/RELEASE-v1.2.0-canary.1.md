# v1.2.0-canary.1 (EXPERIMENTAL canary, NOT the tested release candidate)

This is a **different artifact line** from the 72 h-soak release candidate `v1.1.0-rc.1`. Do not read soak results as applying to it.

| | tested RC `v1.1.0-rc.1` | canary `v1.2.0-canary.1` |
|---|---|---|
| commit | `b5a5aeb577ca` (annotated tag) | `1663c18f4d83` (history was scrubbed of an infrastructure IP before publication; the deployed binary was built from pre-scrub `9da7686c7a82`; trees differ only in two test files, and the scrubbed tag **rebuilds the deployed binary bit-for-bit**, sha256 `8383d8cb…416df2`) |
| contents | v1.1 transport: health-aware pool, adaptive windows, ENOBUFS handling, replay guard, ack, metrics | RC **plus** server-side exits (`PTCPX`/`PEXITS`, `auto`), egress denylist/stream cap, client control socket, SOCKS exit override, mutex/block sampling under pprof, macOS client |
| evidence | 72 h soak of the RC **EARLY TERMINATED BY OWNER at 9.04 h — NOT PASSED** (9.04 of 72 h, 80 cycles; zero failures outside injected faults, no leak found); fuzz, govulncheck, DE1-equivalent run, reliability scenarios | Go tests, exit e2e 22/22 over the real pcap path, 2 GB vs 4 GB DE1-envelope run, DE1 isolated canary deployed; **no soak**, macOS first end-to-end connection verified but live kill-switch/DNS/IPv6 not yet |
| running | Homelab soak stopped early (owner), archive: `docs/bench/2026-12-09/soak-early-termination/` | DE1 `paqetiyoos-mac-server.service`: `8383d8cb…416df2`; Mac app helper/engine from the same source (see `docs/MACOS.md`) |

## Provenance
- Linux engine tarball `paqetiyoos-v1.2.0-canary.1-linux-amd64.tar.gz` sha256 `6a8d47b9866b6c75dd534370327fcc5ff8255172d5a840ab95374471b080d5a0`; go1.27.5, `CGO_ENABLED=1 go build -trimpath -ldflags "-s -w" ./cmd`, built on Homelab cores 6-9. Binaries are **not committed**.
- macOS: `macos/scripts/build-app.sh`; pinned sing-box 1.14.8 (tarball sha256 `89026ec3…564f6`), checksums in `macos/dist/PROVENANCE.json` (not committed; reproduced in the vpn-infrastructure change record).
- Compatibility: servers without `exits` behave as v1.1; clients without `exit` send only v1.1 messages. A v1.2 client with an exit set needs a v1.2 server. No UDP dependency was added.
- Pushing a `v*.*.*` tag triggers `.github/workflows/build-release.yml`, which **publishes a public GitHub Release with multi-arch binaries**. For that reason these refs were published as `review/v1.1.0-rc.1` and `review/v1.2.0-canary.1` (not matching the trigger) until an owner decides on a release.
