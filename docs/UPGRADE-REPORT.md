# Transport upgrade — first tranche: what was done, measured, and NOT done

Branch: `dev/transport-upgrade` (master untouched).

## Measurement method (and its limits)
All numbers come from `internal/tnet/kcp/bench_test.go` (`PAQET_LAB=1 go test ./internal/tnet/kcp -run TestBaseline -v`).
It runs the real `aplConf`/`smuxConf` KCP+smux stack over loopback UDP through `internal/lab` (delay, ±5% jitter, random loss,
100 Mbit/s bottleneck each way), 1 stream, 24 MiB, sha256-verified. It runs on one laptop (macOS arm64), unprivileged.
It does **not** exercise the pcap raw-TCP path, kernel behaviour, real NICs, or CPU cost on a 2 vCPU server. Single run per cell, no
variance/percentiles yet. Baseline rows at 20–100 ms partly overlapped with other test runs on the same machine (CPU contention may understate baseline).

## Result: client window defaults (client-side only, no wire change)
Client defaults changed sndwnd 128→512, rcvwnd 512→1024 (server unchanged: 1024/1024). Raw data: `docs/bench/`.

| RTT | loss | up before → after (Mbps) | down before → after |
|---|---|---|---|
| 20ms | 0 | 43.7 → 51.0 | 52.4 → 55.1 |
| 100ms | 0 | 10.6 → 33.6 | 24.1 → 26.7 |
| 100ms | 1% | 8.2 → 21.0 | 20.6 → 28.8 |
| 200ms | 0 | 5.8 → 13.8 | 14.1 → 17.7 |
| 200ms | 5% | 3.1 → 9.0 | 9.3 → 14.2 |
| 300ms | 0 | 4.0 → 9.8 | 8.9 → 11.1 |

Upload target (+30%) met in the emulator at RTT ≥ 100 ms (2–3×); at 20 ms it is +17%. Download target (+20%) met only in some cells
(+25–55% at high RTT/loss, +5–11% at 0 loss and RTT ≤ 100 ms). Download at high RTT is still far below the bottleneck; cause not yet isolated
(candidates: smux stream window, server sndwnd, KCP no-congestion mode). Not claimed as solved.
Memory: windows grow KCP buffers on demand (~1.4 KB/segment), worst case ≈ 0.7 MB (snd) + 1.4 MB (rcv) per session; not yet measured in soak.

## Implemented
- Health-aware session pool (`internal/client/pool.go`): healthy/degraded/recovering/failed; real PING/PONG with 4 s deadline
  (previously `Ping(false)` only opened a local stream and verified nothing); 3 consecutive failures replace the session;
  single-flight recovery with jittered exponential backoff (0.5–30 s); selection by load × smoothed RTT.
- Removed the global mutex held across ping+redial (one dead session no longer blocks every stream open) and the tight
  retry loop in `newStrm` (now bounded 15 s wait → `ErrNoSession`, SOCKS5 gets a failure instead of hanging).
- Removed the per-stream `go sendTCPF` (extra stream per request); TCP flags are now sent at session (re)creation and every ~30 s.
  NOT verified against a live server — the server stores flags per client addr and only deletes on empty list; check in canary.
- Leak fix: `createConn` closed nothing if `sendTCPF` failed.
- Opt-in `transport.connect_ack` (new PTCPA/PACK message types, same header/version byte): client waits for server dial result.
  Old servers reject PTCPA, so it defaults to false; enable after servers are upgraded.
- Optional loopback-only Prometheus endpoint (`metrics.listen`): all kcp-go SNMP counters (retransmits, FEC, etc.), goroutines, heap, per-session state/RTT/streams/recoveries.
- Tests: pool unit tests (race-clean), protocol round-trip + fuzz, metrics tests, KCP lab benchmark. CI workflow `ci.yml`.

## Findings that changed the plan
- smux v1.5.53 has **no half-close** (`Close` is full close). Half-close is therefore not implemented or claimed.
- `io.Copy` into a smux stream's `WriteTo` returned `closed pipe` ~1 MB into a transfer in the harness; production code uses a manual read loop so it is unaffected, but never use `io.Copy` from smux streams.

## NOT done (do not assume)
72 h soak; Docker/netns/tc lab with the real pcap path; CPU/Mbps measurements; AF_PACKET/PACKET_MMAP; PGO; send-path allocation work (needs a real-path profile first);
adaptive tuning; FEC evaluation; Grafana dashboard; deploy/rollback runbooks beyond the notes below; congestion/burst/interruption/route-change scenarios;
leak/soak tests; replay protection review; the 99.9% request-success and 20% CPU/Mbps targets are unmeasured. No production system was touched.

## Canary notes
1. Upgrade servers first (no behaviour change for old clients). 2. Upgrade one client; confirm sessions stay `healthy` (`paqet_session_state`) and that TCP flag handling still works after 1 h (see TCPF note). 3. Only then set `connect_ack: true`. Rollback: previous binary; config keys are ignored-compatible only if the old binary is built without strict YAML — remove `connect_ack`/`metrics` before downgrading.
