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

The personal canary on DE1 authorises 19 pre-existing egress paths: the DE1 direct exit, Cloudflare WARP, dedicated Psiphon instances, 13 Psiphon packet-tunnel regions, and a health-aware `auto` failover group that never falls back to direct. Exact upstream addresses, ports and tags stay on the server; the private inventory is in the vpn-infrastructure change record.

Several distinct paths share one public exit IP. The GUI's "Verify every exit" shows the observed IP per exit and annotates duplicates, so a duplicated identity is visible rather than hidden. Xray VLESS/Shadowsocks listeners on DE1 are customer **ingress**, not exits, and are not exposed.
