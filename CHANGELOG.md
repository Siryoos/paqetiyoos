# Paqetiyoos Changelog

## Unreleased — dev/transport-upgrade (personal canary build)

### 1.0.0 (macOS product) / v1.2.0 (transport engine)
- macOS app and helper version 1.0.0 (build number = git commit count); engine versioned independently as v1.2.0.
- Stable `com.paqetiyoos.app` bundle identifier, hardened-runtime signing pipeline (`CODESIGN_IDENTITY`), minimal
  (empty) entitlements, and `macos/scripts/notarize-dmg.sh` for DMG + notarytool + stapling + Gatekeeper checks.
  Distribution is still ad-hoc on this Mac: there is no Apple Developer ID identity.
- The privileged installer verifies a Developer ID payload's Team ID across every bundled executable before
  installing it as root.
- DE1 canary now exposes the complete verified exit inventory (19 exits: direct, WARP, dedicated Psiphon, 13
  packet-tunnel regions, and a health-aware `auto` group). The GUI lists them dynamically and annotates exits that
  share one verified public IP.
- CI: pinned the TruffleHog action to a real release tag (the `v3` floating tag does not exist, so the secrets gate
  failed to resolve on every run).
- Build: the pinned Iranian rule sets are reused when the local copy matches `THIRD_PARTY.lock` (reproducible and
  offline); the stale geoip-ir pin was updated to the actually bundled/upstream hash after decompiling and checking it.

### Privacy modes (new)
- Added three documented, GUI-controlled privacy modes: **Smart Routing**, **Strict Privacy**, **Lockdown**.
- Smart Routing: Iranian domains/IPs direct via local ISP; international TCP through the tunnel; intentional direct-routing exceptions are displayed and not classified as leaks.
- Strict Privacy: Iran split tunneling disabled; all supported traffic through the tunnel; DNS protected; IPv6, UDP and QUIC blocked where they cannot be safely transported; existing connections reset on exit change so new connections use the selected exit identity.
- Lockdown: Strict Privacy plus independently enforced fail-closed kill switch that survives helper, GUI and transport crashes; protection restored on startup, sleep/wake, network change, server failure and reconnection; only an explicit user action disables it.

### Privileged helper hardening
- `recoverState()` now preserves the pf kill-switch anchor across a helper crash when Lockdown is active and the user wants to stay connected, so Lockdown is never briefly unprotected during helper recovery.
- Diagnostics never expose the real underlying public IP when Strict Privacy or Lockdown is enabled unless the exit identity was actually observed through the tunnel.
- Exit selection in Strict mode automatically resets existing connections.
- `recoverState` kills only recorded children (pid + verified executable path); never kills by name; never touches unrelated VPN/sing-box processes.
- Installer (`install-helper.sh`) validates payload ownership/permissions/checksums, refuses symlinks, never executes a user-writable binary as root.

### GUI
- Mode picker (Smart / Strict / Lockdown) replaces three contradictory toggles; toggles derive from the selected mode.
- Protection status uses meaningful states: Connecting, Connected, Protected, Degraded, Blocked, Disconnected. "Protected" is green only when the exit identity was observed through the tunnel, not on process liveness alone.
- Stale exit diagnostics cleared on exit switch.
- Removed dead controls and unfinished experimental UI.

### CI/CD
- Added TruffleHog secret scanning to `.github/workflows/ci.yml`.
- All Go tests pass with `-race`; `gofmt` and `go vet` clean.

### Limitations (documented)
- A VPN cannot provide browser/account/device anonymity (fingerprinting, cookies, timezone, locale, app tracking).
- macOS `pf` kill switch cannot enforce per-app exceptions for root-owned processes beyond the dedicated `_paqetiyoos` group; unrelated root processes are not exempt.
- The 72-hour soak was early terminated by the owner at 9.04 h; this is **not** a 72-hour validation.
- Raya (business-critical production) is not migrated without separate authorization.
- The far-side host at 37.32.39.110 presented a changed SSH host key; host-key verification is not bypassed.

## v1.0.0-alpha.21 (previous)
- KCP over raw TCP transport, smux multiplexing, SOCKS5 outbound.
- Opt-in AES-128-GCM, replay guard, connect_ack, autownd.
- Prometheus metrics, alert rules, dashboard.
- Real-pcap lab measurements and reliability scenarios.
