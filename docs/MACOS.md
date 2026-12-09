# Paqetiyoos for macOS (EXPERIMENTAL personal canary)

Status: **experimental, personal canary only**. Not promoted to customer production. Version `0.1.0-experimental.1`.
Source: `macos/` (SwiftUI app, Go root helper, build/install scripts). Built on Apple Silicon with the Command Line Tools only.

## What it is

A native SwiftUI desktop app (window + menu bar item) that connects this Mac to a Paqetiyoos server, routes international TCP through
it, sends Iranian traffic direct, and shows live health. The MacBook-to-server transport is always Paqetiyoos (KCP over raw TCP).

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
  DE1 -->|"exit tag"| X["de | gb2 | gb3 | gbw | us | warp | auto"]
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
bash macos/scripts/build-app.sh                         # light: Go builds in seconds, Swift ~25 s; writes macos/dist/{Paqetiyoos.app,PROVENANCE.json}
cp -R macos/dist/Paqetiyoos.app ~/Applications/          # open it, then Settings > Helper > "Install helper…" (administrator prompt)
```
Provenance (checksums of engine, helper, sing-box, app, rule sets, git commit, toolchains) is in `macos/dist/PROVENANCE.json` and copied into
`vpn-infrastructure/docs/changes/`.

## Verified vs not yet verified (be precise)

Verified (automated, reproducible):
- Go helper unit tests: pf rules, rule order (DNS → IPv6 → private → Iran → UDP reject), settings/profile validation, engine YAML, route/ARP parsers.
- The generated sing-box config **passes `sing-box check` 1.14.8** in split-on and split-off modes.
- App and helper build; app launches; helper API wiring (state, profile, settings, connect refusal with another VPN active) exercised rootless in a scratch root.
- Engine exit selection end to end over the real pcap transport in the lab (22/22 checks, `docs/bench/2026-12-09/exits-e2e-*.json`).

**Not yet verified (needs the administrator prompt on the Mac and the approved DE1 listener):** actual `utun`/route installation, pf kill switch behaviour,
DNS hijack and IPv6 reject on the live system, network-change recovery, sing-box RAM/CPU, speeds and latency to DE1, exit IP/country per exit from the Mac.
The app's **Diagnostics > self-test** checks tunnel up, pf anchor, exit IP, IPv6 blocked, DNS resolver identity vs tunnel IP, and UDP blocked, so these can be proven on first run.
