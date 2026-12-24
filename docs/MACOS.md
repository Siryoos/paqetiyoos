# Paqetiyoos for macOS 1.0.0

Status: **1.0.0 personal deployment**, shipping the Paqetiyoos **v1.2.0** transport engine. Distribution signing is still **ad-hoc** because this Mac has no Apple Developer ID identity (see "Distribution"); an ad-hoc build is not a distributable artifact.
Source: `macos/` (SwiftUI app, Go root helper, build/install scripts). Built on Apple Silicon with the Command Line Tools only.

Acceptance: automated tests, the real-pcap exit e2e (22/22) and the first live MacBook→DE1 canary connection passed. The live packet-capture suite (kill switch, DNS hijack, IPv6/UDP reject, crash and sleep/wake scenarios) is **still pending**: it needs an interactive administrator approval (no passwordless sudo in this session) and there is another VPN holding the default route on this Mac. See `PACKET_CAPTURE_ACCEPTANCE.md`.

## What it is

A native SwiftUI desktop app (window + menu bar item) that connects this Mac to a Paqetiyoos server, routes traffic according to a
selected privacy mode, and shows live health. The MacBook-to-server transport is always Paqetiyoos (KCP over raw TCP).

```mermaid
flowchart LR
  subgraph Mac["MacBook (Apple Silicon)"]
    App["Paqetiyoos.app\nSwiftUI window + menu bar\n(runs as user)"]
    subgraph Helper["paqetiyoos-helper (LaunchDaemon, root)"]
      Sup["supervisor: connect / watch / reconnect\nnetwork-change + crash recovery"]
      PF["pf anchor com.apple/paqetiyoos\nRST drop + kill switch"]
    end
    Eng["paqetiyoos engine\nSOCKS5 127.0.0.1:1080 + control socket"]
    SB["sing-box (managed child)\nTUN utun233, split routing, DNS"]
    Apps["all apps"]
  end
  Apps -->|"every packet (auto_route)"| SB
  SB -->|"international TCP"| Eng
  SB -->|"Iranian domains/IPs, LAN, always-direct"| ISP["local ISP / LAN"]
  Eng ==>|"KCP over raw TCP (pcap)"| DE1["DE1 Paqetiyoos server (isolated canary)"]
  DE1 -->|"exit tag"| X["19 authorised exits: direct, WARP, Psiphon, 13 packet-tunnel regions, auto"]
  App <-->|"unix socket, owner=user, 0600"| Sup
  Sup --> Eng & SB & PF
```

## Why this design (Network Extension evaluated and rejected)

| Option | Verdict |
|---|---|
| `NEPacketTunnelProvider` (Network Extension) | **Not possible here**: needs full Xcode, a paid Apple Developer team, the `packet-tunnel-provider` entitlement and a provisioning profile; this Mac has only the Command Line Tools and **0 signing identities**. Also sandboxed extensions cannot open BPF devices, which the raw-TCP engine needs. |
| Root `utun` (what VPN apps like WireGuard-go/sing-box use unsigned) | **Chosen.** Works unsigned/ad-hoc signed; needs a root helper installed once via the macOS administrator prompt. |
| System SOCKS/PAC proxy only | Rejected: only cooperating apps honour it; no DNS/UDP/IPv6 control; no kill switch. |
| `pf` redirection only | Rejected as sole mechanism (needs a transparent proxy anyway); used for the kill switch and RST suppression. |

The routing engine is **sing-box 1.14.8** (pinned, sha256-verified, GPL-3.0-or-later with SagerNet's naming clause), bundled and run as a
separate child process of the helper. Overhead: ~29 MB download, ~80 MB binary, roughly 40-90 MB RAM while connected (to be measured on first
run, see "Not yet verified"). Lifecycle: started/stopped by the helper only; killed on disconnect, quit, helper stop, and uninstall.
Iranian rule sets: `Chocolate4U/Iran-sing-box-rules` (`geoip-ir.srs`, `geosite-ir.srs`, GPL-3.0, updated 2026-12-08 when pinned); the app
downloads updates, checks the `SRS` header and size, then swaps atomically; the last good copy is kept. Hashes are recorded.
Build inputs are pinned by sha256 in `macos/THIRD_PARTY.lock`: a changed upstream rule set fails the build until it is reviewed and the pin is bumped.

## Privacy modes

Three modes are available from the GUI and enforced by the helper:

| Mode | Iran split | Kill switch | DNS path | UDP/QUIC | IPv6 | Existing connections on exit change |
|---|---|---|---|---|---|---|
| **Smart Routing** | on | on | Iranian direct; international via tunnel | rejected | rejected | new exit only (open streams keep old exit) |
| **Strict Privacy** | off | on | all via tunnel (protected) | rejected | rejected | **reset** so new connections use the new exit identity |
| **Lockdown** | off | on | all via tunnel (protected) | rejected | rejected | **reset**; kill switch enforced independently of the helper |

**Smart Routing** is designed for daily use on Iranian networks. Iranian domains and IP ranges use the local Iranian ISP; international TCP traffic uses Paqetiyoos and the selected DE1 exit. Explicitly authorized local networks and administrative destinations remain accessible. Direct-routing exceptions are intentional and are not classified as leaks.

**Strict Privacy** disables Iran split tunneling, routes supported internet traffic through Paqetiyoos, routes DNS through the protected path, and blocks unsupported IPv6, UDP and QUIC traffic. It resets existing external connections when switching exits so new connections use the selected network identity.

**Lockdown** adds independently enforced fail-closed protection: the kill switch survives helper, GUI and transport crashes, and protection is restored on startup, sleep/wake, network change, server failure and reconnection. Only an explicit user action disables it. An emergency recovery procedure (helper uninstall via `install-helper.sh uninstall`, which restores networking as before) is documented in "Lifecycle".

A VPN cannot eliminate browser fingerprinting, cookies, account identifiers, device identifiers, timezone, locale, or application-level tracking. These limitations are documented in the privacy threat model (`docs/SECURITY.md` and `CHANGELOG.md`).

## Routing policy (first match wins; `macos/helper/singbox.go`)

1. **DNS hijack**: port 53 and sniffed DNS go to sing-box's own resolver. Nothing resolves outside the chosen path.
2. **IPv6**: any IPv6 destination is rejected; AAAA answers are suppressed (`ipv4_only`).
3. **Private / LAN / CGNAT / link-local / multicast** (10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10, 224/4, fc00::/7, fe80::/10) and
   the user's **always-direct** list (Homelab, Raya, SSH hosts; "Import from ~/.ssh/config" button): direct.
4. **Iran split (toggle)**: `*.ir`, `geosite-ir`, `geoip-ir`: direct through the local ISP.
5. **Any other UDP: rejected.** The transport is TCP-only; QUIC/HTTP3 is therefore refused and browsers fall back to TCP.
6. **Everything else (TCP)**: SOCKS5 to the Paqetiyoos engine, using the selected exit.

Split DNS: Iranian names (`.ir`, geosite-ir, always-direct domains) use the **domestic** resolver directly (default: the resolvers the network
handed out, captured at connect; or user-chosen IPs). All other names use **DoH to 1.1.1.1/8.8.8.8/9.0.0.9 sent through the tunnel**.

"Direct" means *the network the Mac is on*. **Outside Iran it does not provide an Iranian IP**, and the UI says so.

## Loop and leak prevention

- sing-box `auto_detect_interface` binds its direct sockets to the physical interface; the transport server IP/32 is also in the direct list.
- The engine's frames are injected with pcap on the physical interface and never traverse the TUN.
- `pf` anchor `com.apple/paqetiyoos` (evaluated through Apple's built-in `com.apple/*` hook, so **/etc/pf.conf and existing rules are never edited**):
  - drops only kernel RSTs from the engine's fixed source port to the server (raw-TCP requirement);
  - with the **kill switch** on: physical interfaces (`en*`, `bridge*`) allow only root-owned sockets (helper, engine, sing-box), LAN/link-local and DHCP; everything else is blocked.
    The anchor lives in the kernel, so a crashed/stopped tunnel does not open a leak. It is removed on disconnect. Enable-token pf reference counting is used (`pfctl -E`/`-X`), so the user's own pf state is untouched.
- Another VPN already carrying internet traffic (e.g. a `utun` default route) makes connect **refuse** with an explanation; other VPN profiles are never modified.

## Lifecycle

- Start at login: a user LaunchAgent written/removed by a toggle in Settings (visible in `~/Library/LaunchAgents/com.paqetiyoos.app.plist`).
- Helper: LaunchDaemon `com.paqetiyoos.helper` (`KeepAlive`); install/uninstall from the app through the macOS administrator prompt.
- Auto-reconnect: exponential backoff 2-32 s; kill switch stays in place while reconnecting.
- Network change (interface, IP, gateway or router MAC differs, polled every 2 s): engine is rebuilt for the new uplink; "network lost" waits for a route.
- Clean shutdown: app quit (default) disconnects first; helper `SIGTERM` tears down routing engine, engine and pf anchor; startup recovery removes stale anchors/orphans.
- Uninstall: `install-helper.sh uninstall` (or `purge` to also delete the stored key/profile). Nothing is changed outside the anchor, so networking is restored by construction.

## Install / build

```bash
bash macos/scripts/build-app.sh                         # APP 1.0.0 / engine v1.2.0; Go builds in seconds, Swift ~25 s
                                                        # writes macos/dist/{Paqetiyoos.app,PROVENANCE.json}
ditto macos/dist/Paqetiyoos.app ~/Applications/Paqetiyoos.app
                                                        # open it, then Settings > Helper > "Install helper…" (administrator prompt)
```

`build-app.sh` builds the engine (VERSION-independent `ENGINE_VERSION`, default `v1.2.0`) and the macOS product
(`VERSION`, default `1.0.0`) separately; `CFBundleVersion` is the git commit count. Provenance (checksums of engine,
helper, sing-box, app, rule sets, git commit, toolchains, and whether the build is signed or ad-hoc) is in
`macos/dist/PROVENANCE.json` and copied into `vpn-infrastructure/docs/changes/`.

## Distribution (signing and notarization)

The build pipeline is complete, but the credentials are not present on this Mac:

- `build-app.sh` signs every nested executable and the app with the hardened runtime and a secure timestamp when
  `CODESIGN_IDENTITY` is set to a **Developer ID Application** identity; otherwise it ad-hoc signs and records
  `"signing": "ad-hoc"` in `PROVENANCE.json`.
- `macos/scripts/notarize-dmg.sh` builds the DMG, notarizes app and DMG with `notarytool`, staples both, and verifies
  with `codesign`, `spctl` and `stapler`. It refuses to run without a Developer ID signature and notary credentials.
- Entitlements are deliberately empty (`macos/entitlements/`): the app is not sandboxed and root comes from launchd,
  not from entitlements.
- The privileged installer verifies the Team ID of every bundled executable against the app before installing any of
  them as root when the payload is Developer-ID signed.

**Missing prerequisite (only this):** an Apple Developer Program team and a `Developer ID Application` certificate
(plus a notarytool keychain profile). Everything else is implemented and tested up to that boundary. Never disable
Gatekeeper/SIP to work around it.

## Verified vs not yet verified (be precise)

Verified (automated, reproducible):
- Go helper unit tests: pf rules, rule order (DNS → IPv6 → private → Iran → UDP reject), settings/profile validation, engine YAML, route/ARP parsers, peer-credential authorization, recorded-process recovery (never kills by name), and the serialized connect/disconnect lifecycle under `-race` (40 interleavings: no stale process, pf rule or state file survives a disconnect).
- The generated sing-box config **passes `sing-box check` 1.14.8** in split-on and split-off modes.
- App and helper build; app launches; helper API wiring (state, profile, settings, connect refusal with another VPN active) exercised rootless in a scratch root.
- Engine exit selection end to end over the real pcap transport in the lab (22/22 checks, `docs/bench/2026-12-09/exits-e2e-*.json`).
- First real MacBook → DE1 canary connection (2026-12-09): utun233 installed, pf anchor loaded, engine and sing-box up, exit probe answered. The installed helper daemon is supervised by launchd; the app icon is generated from `macos/assets/AppIcon-source.png`.

**Not yet verified (needs the administrator prompt on the Mac and no competing VPN):** kill-switch behaviour under a real leak attempt, DNS hijack and IPv6 reject on the live system, network-change recovery, sing-box RAM/CPU, speeds and latency to DE1, exit IP/country per exit from the Mac. A connect is currently refused while another VPN (observed `utun6` on 2026-12-10) carries the default route; Paqetiyoos deliberately never disconnects other VPNs.
The app's **Diagnostics > self-test** checks tunnel up, pf anchor, scoped kill switch, exit IP, IPv6 blocked, DNS hijack, and UDP blocked, so these can be proven on first run.

## Privileged helper trust boundary

- **GUI (`Paqetiyoos.app`, user uid 501)**: untrusted input source. It may only *request* operations over the unix socket; it never runs as root.
- **Local user**: owns the socket (0600) and the app bundle. The helper authenticates every connection by kernel peer credentials (`LOCAL_PEERCRED`), accepting only root and the uid recorded at install time. Socket permissions alone are not the boundary.
- **Helper (`paqetiyoos-helper`, root, launchd)**: validates every field (`Profile.validate`, `Settings.validate`), bounds request bodies (64 KiB), executes children by argv only (no shell), stores the key root-0600 and never returns it. It is the only component that installs routes/pf rules, and it does so only inside `com.apple/paqetiyoos`.
- **Children (engine, sing-box)**: started by the helper in their own process group. The kill switch passes only the dedicated `_paqetiyoos` group (sing-box), never all root processes. Recovery kills only pids recorded in `/var/db/paqetiyoos-state.json` after verifying the executable path, so PID reuse cannot hit an unrelated process.
- **Installer**: runs as root through the macOS administrator prompt. It refuses symlinks, foreign-owned or group/world-writable payload files, verifies `SHA256SUMS`, and never executes the user-writable app-bundle helper as root (recovery uses the installed root-owned helper only). Because the app bundle is user-owned, a compromised *same-user* process remains equivalent to that user's own authority plus social engineering; this residual risk is why the helper does not expose arbitrary command execution.

