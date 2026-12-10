# Operations: deploy, canary, rollback, monitoring

Applies to `dev/transport-upgrade`. The lab (`lab/`) is the only environment used for transport benchmarks. Since 2026-12-09 an **isolated personal canary** runs on DE1 (separate unit/user/port 47731/key, loopback-only upstreams, destination denylist, stream cap) for the macOS client: deployment and rollback are in the vpn-infrastructure runbook `docs/runbooks/paqetiyoos-mac-canary.md`. On 2026-12-10 its authorised exit list was expanded to the full verified DE1 egress inventory (19 exits, `docs/EXITS.md`); no customer unit, route or firewall rule was changed. Customer production has not been touched.

## Compatibility rules (verified by `lab/interop.sh`, results in `docs/UPGRADE-REPORT.md`)
- Transport stays KCP over raw TCP frames. No UDP listener or dependency was added.
- Wire format is unchanged for existing messages. New keys are ignored by older binaries (`internal/conf/yaml_test.go`).
- Opt-in features, all default OFF: `transport.connect_ack`, `kcp.autownd_mbps`, `kcp.replay_guard`, `kcp.block: aes-128-gcm` (GCM requires both ends to change together).
- Changed defaults: client `sndwnd` 128→1024 and `rcvwnd` 512→1024 (client-side only; see report for the measured trade-off).

## Rollout order
1. **Servers first.** The new server serves old clients unchanged. Enable `metrics.listen: 127.0.0.1:9101` and scrape it (loopback only; use a local exporter/SSH tunnel). Keep the previous binary next to the new one.
2. **One canary client** (a non-critical user or a second client instance on a spare port). Watch for 24 h: `paqet_session_state` stays 0, `paqet_session_streams_killed_total` flat, retransmit ratio, CPU cores (`paqet_process_cpu_seconds_total`), RSS.
3. **Remaining clients** in batches; 1 h between batches.
4. **Only then** consider opt-ins, one at a time, each with its own 24 h watch: `replay_guard` (server) → `connect_ack` (client, needs all servers upgraded) → `autownd_mbps`. `aes-128-gcm` needs a coordinated key/cipher switch and is a maintenance-window change.

## Rollback
- Binary: stop, swap back to the previous binary, start. No state migration exists; configs remain valid for the old binary (unknown keys ignored).
- Opt-ins: delete the key and restart that process. `connect_ack` must be removed from a client before pointing it at an un-upgraded server (otherwise streams fail after ≤12 s).
- Rollback triggers (any one): sessions not healthy for >5 min, request failures >0.1% over 15 min against the pre-canary baseline, CPU cores >1.6 sustained on DE1, RSS growth >100 MB/h, goroutines monotonic.

## Required host setup (unchanged from upstream)
`iptables -t raw` NOTRACK for the port in both directions and an RST drop rule on the server (see README). The lab scripts set the same rules inside network namespaces.

## Monitoring
- Endpoint: `metrics.listen` (loopback only, validated at startup). `metrics.pprof: true` additionally serves `/debug/pprof` on the same loopback listener; leave it off in normal operation.
- Dashboard: `deploy/grafana/paqet-transport.json` (import; Prometheus datasource). Alerts: `deploy/prometheus/paqet-alerts.yml`.
- Key series: `paqet_session_state` (0 healthy, 1 degraded, 2 recovering, 3 failed), `paqet_session_streams_killed_total`, `paqet_kcp_retrans_segs / out_segs`, `paqet_tx_queue_full_dropped_total`, `paqet_process_cpu_seconds_total`, `paqet_process_resident_memory_bytes`, `paqet_goroutines`, `paqet_replay_rejected_sessions_total`, server `paqet_server_*`.

## Tuning notes
- `kcp.autownd_mbps` sizes windows from measured RTT; set it to the real per-session bandwidth ceiling, not higher. Overshooting the bottleneck inflates retransmits (see report: 6% retransmits at a 100 Mbit shaper with a 100 Mbit target).
- `smuxbuf`/`streambuf` are per-session memory budgets; multiply by `conn` and by concurrent clients when sizing against 2 GB.
- Pool health knobs are constants in `internal/client/pool.go`; they are not configurable on purpose.
