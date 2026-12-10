# Paqetiyoos Changelog

## Unreleased — dev/transport-upgrade (personal canary build)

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
