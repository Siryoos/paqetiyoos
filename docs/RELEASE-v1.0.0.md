# Paqetiyoos 1.0.0 (macOS) with Paqetiyoos Core v1.2.0

First stable product release line. The macOS product and the transport engine
are versioned independently; the wire protocol version is unchanged.

| | Version | Artifact |
|---|---|---|
| macOS product | **1.0.0** (build 222) | `Paqetiyoos.app`, bundle id `com.paqetiyoos.app` |
| Transport engine | **v1.2.0** | `paqetiyoos` (darwin-arm64 / linux-amd64) |
| Privileged helper | **1.0.0** | `paqetiyoos-helper` |
| Wire protocol | v1 (unchanged) | compatible with older peers as documented in `docs/OPERATIONS.md` |

Source: branch `dev/transport-upgrade`, commit `c383adfaf1a3`, clean tree.
Toolchains: Go 1.27.0, Swift 6.4.2 (Apple Silicon, Command Line Tools).

## Build provenance (macOS bundle)

Two consecutive builds from the same clean tree produced identical binaries
(engine, helper and app executable), so these checksums are reproducible:

| Component | sha256 |
|---|---|
| `paqetiyoos` (engine) | `1684114ec57afd664e28ff4ab9733dd0c77791b076b8b0d8b672c96c452c76f8` |
| `paqetiyoos-helper` | `1393149c3544e1f211da455ca4b4f8323c24d8383aca1291c3252b4e6bd1715f` |
| `Paqetiyoos` (app) | `7e1aba0f90be5fa38c98ebd67e5599499c9faf7ee94d8129f702751f7b2f7b10` |
| `sing-box` 1.14.8 | `f74f8161e8f6c690df4dbd1e159d777eb0df58ce8a8bbe3a9ec87ab302343d92` |
| `geoip-ir.srs` | `301294c6edac7cebc78010502c0491d59e5c52caae7d31a78a3c4b13e60d68ed` |
| `geosite-ir.srs` | `59ad4f15d78b27017315da1de79ebb3250ad1ba7a870b2424319285f7864cbe0` |

`macos/dist/PROVENANCE.json` is the machine-readable form. Binaries are not
committed.

## Acceptance status (be precise)

Verified:

- `go vet` clean, `gofmt` clean, `go test -race ./...` pass (helper suite
  includes the serialized connect/disconnect lifecycle), protocol fuzz
  2.1M executions without a crash.
- Exit selection end to end over the real pcap transport in the lab:
  22/22 checks (`docs/bench/2026-12-09/exits-e2e-*.json`).
- First live MacBook→DE1 canary connection (utun233, pf anchor, engine and
  sing-box up, exit probe answered); DE1 canary unit healthy with the full
  exit inventory, 14.4 MB idle RSS against a 256 MB cap.
- The generated sing-box config passes `sing-box check` 1.14.8 in split-on and
  split-off modes.

Not verified / blocked (not failures):

- 72 h soak: **owner-terminated at 9.04 h, not passed**. This release is made
  without it by explicit owner decision; it is not a 72 h validation.
- Live packet-capture suite (kill switch, DNS hijack, IPv6/UDP/QUIC/STUN,
  crash, sleep/wake, network change): needs non-interactive `sudo tcpdump`,
  no competing VPN on the default route, and one administrator approval to
  install the matching helper. See `PACKET_CAPTURE_ACCEPTANCE.md`.

## Signing and distribution

This build is **ad-hoc signed** (`"signing": "ad-hoc"`): this Mac has no
Developer ID identity. It is installable on this Mac but is **not** a
notarized distribution artifact and Gatekeeper will not accept it elsewhere.

To produce the distributable DMG once an Apple Developer ID Application
certificate and a notarytool keychain profile exist:

```bash
CODESIGN_IDENTITY="Developer ID Application: <Name> (<TEAMID>)" \
  bash macos/scripts/build-app.sh
NOTARY_PROFILE=<profile> CODESIGN_IDENTITY="Developer ID Application: <Name> (<TEAMID>)" \
  bash macos/scripts/notarize-dmg.sh
```

The notarization script refuses to run without a real Developer ID signature.
No public release is triggered: publishing happens only by pushing a `v*.*.*`
tag, which this release deliberately does not do.

## Install and rollback

- Install: `ditto macos/dist/Paqetiyoos.app ~/Applications/Paqetiyoos.app`,
  then Settings › Helper › Install helper (administrator prompt).
- Rollback: keep the previous bundle; replace `~/Applications/Paqetiyoos.app`
  with it and reinstall the matching helper. The helper can also be removed
  with `install-helper.sh uninstall` (restores networking as before).
  On DE1 the canary rollback is in
  `vpn-infrastructure/docs/runbooks/paqetiyoos-mac-canary.md`.
