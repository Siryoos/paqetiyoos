# Server-side exit selection (v1.2, opt-in)

Goal: one Paqetiyoos server fronts several *existing* egress paths; each client picks its own, per stream, with no global state.

Wire (all opt-in; servers/clients without `exits` behave exactly as v1.1):
- `PTCPX (0x08)`: `[taglen][tag][hostlen][host][port]`; answered with `PACK` (0 ok, 1 dial failed, 2 unknown exit, 3 denied, 4 stream cap).
- `PEXITS (0x09)` → `PEXITL (0x0A)`: JSON list of authorised `{tag,label,country,kind}`; **upstream addresses are never sent**.

Server config (`exits`, `egress`): `kind: direct | socks5 | auto`. `socks5` upstreams must be loopback; hostnames are passed unresolved (resolved at the exit).
`auto` tries `members` in order starting from the last one that worked. `egress.deny_private` + `deny_cidrs` refuse loopback/RFC1918/link-local/CGNAT/multicast,
`localhost`/`.internal`/`.local`/single-label names and listed CIDRs (re-checked on the resolved address for direct dials, defeating DNS rebinding);
`max_streams` caps concurrent exit streams. Refusals are counted in `paqet_server_egress_rejected_total`.

Client: `exit: tag` (default), control socket (`control.socket`): `GET /v1/status|/v1/exits`, `POST /v1/exit {tag,reset}`, `POST /v1/reset`;
SOCKS5 `exit_override: true` lets a loopback client pin one connection (`user=exit`, `pass=<tag>`) without touching the global choice.

Exit-change semantics (tested): a change affects **new** connections only; open connections keep their exit; `reset:true` closes open exit streams so apps reconnect.
Isolation: state lives in the client process; the server holds no per-client routing state, so changing an exit cannot affect other clients.

## DE1 exit inventory (2026-12-10)

The personal canary on DE1 authorises 19 exits. They are all pre-existing egress paths; the transport is always Paqetiyoos and the choice is per client:

| Kind | Tags |
|---|---|
| direct (DE1 host) | `de` |
| WARP | `warp` (Cloudflare WARP, `warp=on`) |
| dedicated Psiphon | `us` (:8086), `gb2` (:28321), `gb3` (:28322), `gbw` (:28323, Psiphon over WARP) |
| packet-tunnel regions | `pk-de pk-fr pk-nl pk-ch pk-at pk-pl pk-ro pk-gb pk-us pk-us2 pk-us3 pk-auto` |
| health-aware failover | `auto` (never falls back to direct) |

Verified duplicates (same public IP through different paths): `gb2`/`gb3`/`pk-gb` = 77.68.55.27 (GB); `us`/`pk-us` = 216.250.114.177 (US); `pk-auto`/`pk-us3` = 74.208.179.147 (US). The GUI's "Verify every exit" shows the observed IP per exit and annotates these duplicates. Xray VLESS/Shadowsocks listeners on DE1 are customer **ingress**, not exits, and are not exposed.
