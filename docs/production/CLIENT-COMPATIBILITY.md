# Client compatibility

What the client supports, and how each claim was checked. Evidence levels:

- **unit**: automated test in this repository, run on Linux by `.github/workflows/ci.yml`
- **emulated**: automated test over the real KCP/TLS/smux stack on UDP loopback, some with
  an emulated slow link. It does not use the raw socket.
- **manual**: done by hand once, recorded in `docs/`
- **not tested**: implemented, never observed working
- **none**: does not exist

## Platforms

| Capability | Linux | macOS | Windows | Android | iOS |
|---|---|---|---|---|---|
| Transport over a raw socket | manual (lab, `docs/UPGRADE-REPORT.md`), without account and TLS | manual (one canary connection, `docs/MACOS.md`), without account and TLS | not tested at runtime; cross-compiles and passes `go vet` in CI (windows job) | none | none |
| Account and pinned TLS, client side | emulated | same code, not tested there | same code, not tested there | none | none |
| `paqet import`: parsing, rendering, files | unit | same code, not tested there | not tested; file modes do not apply | none | none |
| `paqet import`: network detection | unit (fixture text) | unit (fixture text), not tested on a Mac | none: values are passed as flags | none | none |
| Desktop app | none | app exists; profile import: helper unit, GUI button **not compiled** | none | none | none |
| Full path: import, raw socket, TLS, account | not tested | not tested | not tested | none | none |

There is no Android or iOS client. A raw-packet transport needs root on Android and is
not possible for an iOS app.

**Third-party VPN clients cannot import this profile.** V2RayNG, V2RayN, Hiddify, NekoBox,
Streisand, sing-box, Clash and similar programs do not implement this transport. There is
no share link or QR format for them. They can only use a running paqet client as an
ordinary SOCKS5 proxy.

## Install

The client needs raw packet access: root, or on Linux `CAP_NET_RAW`.

1. Install the packet capture library: libpcap on Linux (part of macOS), Npcap on Windows.
2. Import the profile. Prefer standard input, so that no copy stays on disk:

       paqet import - --dir ~/.config/paqet < profile.json

3. Start it: `sudo paqet run -c ~/.config/paqet/client.yaml`. Applications use the SOCKS5
   proxy on `127.0.0.1:1080`.

If detection fails, pass `--interface`, or all of `--interface`, `--address` and
`--gateway-mac`. The latter is required on Windows (together with `--guid`), for a server
reached over IPv6, and for links without an Ethernet gateway. Windows interface aliases
longer than 15 characters are rejected by the configuration and must be renamed.

The configuration holds the address and gateway of the current network. After moving to
another network, run the import again with `--force`. The macOS app detects changes itself.

### macOS app

The helper accepts a profile on its local socket and in the app under
Settings > Profile > Import profile. The profile's server must be an IPv4 address. The app
always uses one transport connection, whatever `transport.conn` says.

**Signing: the app is ad-hoc signed and not notarized. It is not ready for public
distribution**; Gatekeeper blocks it on other Macs. That needs an Apple Developer ID, see
`docs/MACOS.md`.

## Upgrade

Replace the binary and restart; the configuration stays valid. Strict profiles need a server
with `transport.tls` and accounts, so upgrade servers first. A client without these settings
keeps the previous wire format.

A new profile (rotated token, key or pin) is imported with `--force`. Files are replaced one
by one, each atomically. If the import is interrupted, run it again.

## Secret storage

- `paqet import` creates the directory with mode 0700, refuses one that other users can
  access, and writes `kcp.key`, `account.token` and `client.yaml` with mode 0600. Only the
  first two contain secrets. They are not encrypted and not in a system keychain.
- On Windows the files inherit the access rights of the directory.
- The macOS helper stores the profile root-only (0600). It never returns the key or token.
- Secrets are not printed or logged; validation errors name the field only.
- The profile is a credential. Delete it after the import.

## Behaviour when the server refuses the account

For unauthorized, disabled, expired and quota exceeded, the client keeps running, logs one
line, rejects new connections at once and asks again every 15 s to 2 min. It recovers
without a restart. Existing connections are never replayed.

- `paqet_client_account_refused{reason}` is 1 while refused
- `paqet_client_account_refusals_total{reason}` counts attempts
- `paqet_session_state` is 4 for a refused session

The same applies when the server key does not match the pinned key (reason `server_key`).
The client then sends neither token nor data.

## Session slots and restarts

On a clean exit the client signs off (`PCLOSE`), which frees its session slot at once on a
server that supports it (NODE-API.md section 10). Client and server are each tested over
the real transport, but not yet against each other. This takes at most about 0.5 s. After a crash, or if the message is lost, the server
may still count the old session and answer "limit reached" (status 4) for a while. The
client treats that as temporary and keeps reconnecting at its normal pace.

## Slow links: the early failure at 400 ms, 5% loss, 1 Mbit/s

This was a defect, not a load-tool timeout. A KCP window of 1024 segments queues for about
11 s at 1 Mbit/s. A lost segment is sent again behind that queue, so nothing is delivered in
order until it arrives. With the former default smux keepalive timeout of 8 s the
client took the live session for dead and closed it.

Emulated link, two downloads for up to 60 s, six seeds each (CI run 51529038708):

| Window | Keepalive timeout | Sessions killed | Longest stall |
|---|---|---|---|
| 1024 | 8 s | 6 of 6, after 16-48 s | 9.1-10.9 s |
| 1024 | 20 s | 0 of 6 | 10.7-18.8 s |
| 1024 | 30 s | 0 of 6 | 10.6-20.3 s |
| 512 | 8 s | 1 of 6 | 5.8-9.8 s |
| 128 | 8 s | 0 of 6 | 2.0-2.7 s |

In 5 of 6 further runs a reconnect also failed at 8 s: the authentication reply waited
behind data still queued for the old session.

- The default `smuxktimeout` and the TLS handshake deadline are now 30 s on both roles,
  imported profiles set the former explicitly, and the client waits up to 30 s for
  authentication. Tests: `TestSlowLinkSessionSurvives`,
  `TestSlowLinkReauthenticatesBehindBacklog`; `TestSlowLinkKeepaliveKillsLiveSession` keeps
  the defect reproducible.
- Uploads depend on the timeout of the **server**: it needs this release or an explicit
  `smuxktimeout: 30`. Uploads were not measured.
- A dead path is still noticed quickly: the transport closes a connection on which no
  packet at all arrived for 12 s, and the client then reconnects within a few seconds.
  Only a path that delivers packets but no data in order waits for the 30 s limit.
  Test: `TestSilentPathIsReplacedWhileBusy`.
- On links this slow, set `rcvwnd` and `sndwnd` to 128 on both sides. On the emulated link that passed
  24 of 24 runs with no failed probe; the default window passed 7 of 16 downloads (runs 51610980672, 51613822503).
  Do not use 128 elsewhere: it limits a 20 ms / 500 Mbit/s path to 47 Mbit/s.
- The opt-in adaptive send window (`adaptive_sndwnd`, off by default) was tested on the
  emulated deep-buffer link (400 ms RTT, 5% loss, 1 Mbit/s, full queue). In CI run
  51545688442 the upload direction still produced delivery stalls up to 10.5 s and slowest
  requests up to 29 s, with 529-647 kbit/s goodput. It does not reliably bound the queue;
  do not enable it on deep-buffer links. The 30 s keepalive keeps those sessions alive.
  `TestAdaptiveWindowBoundsQueue` records these samples as evidence instead of gating CI.
