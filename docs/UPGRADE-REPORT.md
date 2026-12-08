# Transport upgrade — first tranche: what was done, measured, and NOT done

Branch: `dev/transport-upgrade` (master untouched).

## Measurement method (and its limits)
All numbers come from `internal/tnet/kcp/bench_test.go` (`PAQET_LAB=1 go test ./internal/tnet/kcp -run TestBaseline -v`).
It runs the real `aplConf`/`smuxConf` KCP+smux stack over loopback UDP through `internal/lab` (delay, ±5% jitter, random loss,
100 Mbit/s bottleneck each way), 1 stream, 24 MiB, sha256-verified. It runs on one laptop (macOS arm64), unprivileged.
It does **not** exercise the pcap raw-TCP path, kernel behaviour, real NICs, or CPU cost on a 2 vCPU server. Single run per cell, no
variance/percentiles yet. Baseline rows at 20–100 ms partly overlapped with other test runs on the same machine (CPU contention may understate baseline).

## Result: client window defaults (client-side only, no wire change)
Client defaults changed sndwnd 128→512, rcvwnd 512→1024 (server unchanged: 1024/1024).
Quiet-machine reruns, 3 runs per config, median [min–max] Mbps (`docs/bench/rerun-quiet.txt`; the earlier single-run files in `docs/bench/` partly overlapped other jobs and are superseded):

| RTT | loss | upload old → new | change | download old → new | change |
|---|---|---|---|---|---|
| 20ms | 0 | 43.9 → 52.4 | +19% | 52.4 → 54.8 | +5% |
| 20ms | 1% | 29.4 → 44.3 | +51% | 43.5 → 53.7 | +23% |
| 100ms | 0 | 10.6 → 25.4 | +141% | 24.3 → 30.3 | +25% |
| 100ms | 1% | 8.2 → 21.7 | +163% | 20.6 → 26.0 | +26% |
| 200ms | 0 | 5.8 → 13.8 | +137% | 14.8 → 16.5 | +12% |
| 200ms | 1% | 4.5 → 13.0 | +192% | 12.3 → 15.4 | +25% |

Upload target (+30%) is met in the emulator in every cell except 20 ms/0% loss (+19%). Download target (+20%) is met in about half the cells (not at 0 loss/low RTT, nor 200 ms/0 loss).
Download at high RTT is still far below the 100 Mbit bottleneck; the cause is not isolated (candidates: smux stream window, server sndwnd, KCP no-congestion mode).
5% loss and 300 ms cells exist only in the single-run files. Memory is not measured; worst-case KCP buffers are roughly 0.7 MB (snd) + 1.4 MB (rcv) per session by arithmetic.

## Implemented
- Health-aware session pool (`internal/client/pool.go`): healthy/degraded/recovering/failed; real PING/PONG with 4 s deadline
  (previously `Ping(false)` only opened a local stream and verified nothing); a failed ping only marks a session degraded; it is replaced when it is closed, or after 3 misses while idle, or after 12 misses even if busy (pings share the KCP queue with bulk data, so a busy session can legitimately miss them; streams lost this way are counted in `paqet_session_streams_killed_total`). In the lab at 300 ms RTT/5% loss/3 Mbit with a saturating upload, ping latency was 0.7–1.9 s (limit 4 s), so the policy is not triggered there; slower links were not tested;
  single-flight recovery with jittered exponential backoff (0.5–30 s); selection by load × smoothed RTT.
- Removed the global mutex held across ping+redial (one dead session no longer blocks every stream open) and the tight
  retry loop in `newStrm` (now bounded 15 s wait → `ErrNoSession`, SOCKS5 gets a failure instead of hanging).
- Removed the per-stream `go sendTCPF` (extra stream per request); TCP flags are now sent at session (re)creation and every ~30 s.
  NOT verified against a live server — the server stores flags per client addr and only deletes on empty list; check in canary.
- Leak fix: `createConn` closed nothing if `sendTCPF` failed.
- Opt-in `transport.connect_ack` (new PTCPA/PACK message types, same header/version byte): client waits for server dial result.
  Old servers reject PTCPA, so it defaults to false; enable after servers are upgraded.
- Optional loopback-only Prometheus endpoint (`metrics.listen`): all kcp-go SNMP counters (retransmits, FEC, etc.), goroutines, heap, per-session state/RTT/streams/recoveries.
- Tests: connect-ack e2e (success, refusal, old-server fail-fast, legacy mode), pool unit tests (race-clean), protocol round-trip + fuzz, metrics tests, KCP lab benchmark. CI workflow `ci.yml`.

## Findings that changed the plan
- smux v1.5.53 has **no half-close** (`Close` is full close). Half-close is therefore not implemented or claimed.
- Harness observation only (cause not root-caused): `io.Copy` reading a smux stream returned `closed pipe` ~1 MB into a transfer; the harness uses a manual read loop, as does production `CopyT`.

## NOT done (do not assume)
72 h soak; Docker/netns/tc lab with the real pcap path; CPU/Mbps measurements; AF_PACKET/PACKET_MMAP; PGO; send-path allocation work (needs a real-path profile first);
adaptive tuning; FEC evaluation; Grafana dashboard; deploy/rollback runbooks beyond the notes below; congestion/burst/interruption/route-change scenarios;
leak/soak tests; replay protection review; the 99.9% request-success and 20% CPU/Mbps targets are unmeasured. No production system was touched.

## Canary notes
1. Upgrade servers first (no behaviour change for old clients). 2. Upgrade one client; confirm sessions stay `healthy` (`paqet_session_state`) and that TCP flag handling still works after 1 h (see TCPF note). 3. Only then set `connect_ack: true`. Rollback: previous binary. `conf.LoadFromFile` uses non-strict go-yaml `Unmarshal`, so the new `connect_ack`/`metrics` keys are ignored by older binaries (`internal/conf/yaml_test.go`).
