# Transport upgrade report (living document)

Branch `dev/transport-upgrade`. Master untouched. Pushed for review as a draft PR; the RC line is `review/v1.1.0-rc.1`, the newer canary line `review/v1.2.0-canary.1` (see `docs/RELEASE-v1.2.0-canary.1.md`). Nothing in this branch is deployed to customers; the canary server runs on DE1 for one personal client.

## Completion checklist (evidence-backed; unchecked = not done)
Legend: [x] done and verified, [~] partly, [ ] not done.

- [x] Real-pcap lab (netns+veth+tc netem in a capped container on Homelab) — `lab/`, results in `docs/bench/`
- [x] Baseline (master 625b549) vs new, full RTT×loss×direction grid, 3 reps — `docs/bench/lab-sweep1-real-pcap.jsonl`
- [x] ENOBUFS root cause + fix — `internal/socket/txerr.go`, test `txerr_test.go`; before/after `docs/bench/lab-collapse-after-txfix.txt`
- [x] Buffer×window matrix, 10 reps/config, after the fix — `docs/bench/2026-12-08/matrix.jsonl` (analysis below)
- [x] 20 ms download regression root-caused — client `rcvwnd` 1024 (below); `reg20.jsonl`, `reg20b.jsonl`
- [x] Old/new interoperability on the real path, sha256-verified — `interop.jsonl` (below)
- [x] Replay / duplication / tamper / nonce tests + opt-in replay guard — `internal/tnet/kcp/security_test.go`, `replay_test.go`, `docs/SECURITY.md`
- [x] Prometheus metrics (process, GC, allocs, server, autownd, TX queue, replay) — `internal/metrics`, `internal/server/stats.go`
- [x] Alert rules pass `promtool check rules` (9 rules, Prometheus v2.55.1 on Homelab)
- [x] Dashboard + alert metric names cross-checked against a live server and client scrape (guard, ack and autownd enabled): 37 referenced, 60 exposed, 0 missing — `lab/check-metrics.py`, `docs/bench/2026-12-08/metrics-scrape/`
- [~] CI gates written (`.github/workflows/ci.yml`: gofmt, vet, race, fuzz, govulncheck, perf gate, artifact validation, build+sha256); perf gate ran locally (up 2.55×, down 1.30× vs old defaults); the workflow has not run on GitHub
- [x] Window-overshoot / retransmit / shaper-drop investigation — `overshoot2.jsonl`, `resend.jsonl` (section 2.3)
- [x] Final default selection — client sndwnd 512→1024, rcvwnd 1024 kept (section 2.8; `final2.jsonl`, `final3.jsonl`)
- [x] DE1-equivalent run (2 vCPU / 2 GB cgroup + competitor): throughput, CPU/Gbit, peak RSS, GC, goroutines, drops — section 2.7 (prod binary fails 4-stream load with ENOBUFS; new binary 0 failures, 44 MB RSS max)
- [~] CPU + syscall + alloc + mutex/block profiling done, PGO measured and rejected (2.9, 3.3); AF_PACKET/sendmmsg deliberately deferred with data (3.3)
- [~] Wire-level pacing measured on the WG path and rejected (2.6); FEC evaluated (3.4; stays opt-in)
- [~] Reliability scenarios run once each (section 2.10): slow-link cell re-run (3.5): timeouts explain most failures, one early failure unexplained; leak check only ~4 min
- [x] TCP-flags resend verified after server restart (section 2.11; 13 default-flag packets leak at recovery, then restored)
- [x] Replay guard / connect_ack / autownd on the real path incl. master client vs guarded server — 8/8 ok (section 2.11)
- [x] Release candidate v1.1.0-rc.1 built reproducibly (identical sha256 from two builds), provenance in `docs/RELEASE-v1.1.0-rc.1.md`; GitHub CI run still pending
- [~] **72 h soak: EARLY TERMINATED BY OWNER at 9.04 h (80 cycles) — NOT PASSED.** The owner ended the test on 2026-12-09 17:24 UTC after 32 554 s of a planned 72 h. Final measurements: 146 714 transfers ok, 200 failed (all in fault-injection cycles), zero failures in cycles without injection, zero failed post-injection health transfers, no process deaths or setup failures, client goroutine slope 0.012/h, stable RSS, 0 TX-queue drops, 0 CPU-throttle periods. The differential pprof reproduction (28 session recoveries, 746 retransmits) found no client goroutine leak; idle floor 20 goroutines / 10 fds. Archived with checksums in `docs/bench/2026-12-09/soak-early-termination/` (`FINAL_STATUS`: `status=EARLY_TERMINATED_BY_OWNER`, `passed=false`). This validates neither the full 72 h nor the macOS canary line.

# Part 2: real-pcap measurements (Homelab, 2026-12-08)

Conditions for every number below: Homelab docker container `paqet-lab` (image `paqet-lab:5/6`), pinned to host cores 12-19 (server 12-13, client 14-15, load tool 16-19), kernel netns+veth+`tc netem` (delay split per direction, jitter RTT/20 unless noted, `limit 3000` packets),
100 Mbit/s bottleneck each way unless noted, one SOCKS5 stream, 32-64 MiB per run, sha256 verified end to end by `lab/labtool`. Binaries: base = master `625b549`, new = this branch. Raw rows: `docs/bench/2026-12-08/*.jsonl`. Host load average was 5-8 from unrelated production workloads on the same machine (cores outside 12-19), so absolute values carry that noise; comparisons are within the same sweep.

## 2.1 Buffer x window matrix after the ENOBUFS fix (rtt 200 ms, 100 Mbit/s, download, 10 reps/config, 0 failures in 180 transfers)
| streambuf/smuxbuf | windows | loss 0: median Mbps [min-max] | loss 1%: median [min-max] | CPU s/Gbit (cli+srv) |
|---|---|---|---|---|
| 2/4 MiB (default) | default | 41.1 [37.6-41.4] | 22.5 [22.0-23.1] | 7.3 |
| 2/4 | static 4096 | 46.6 [41.6-47.2] | 27.5 [25.8-28.6] | 6.6 |
| 2/4 | autownd 100 | 46.7 [35.5-47.2] | 27.4 [25.7-29.3] | 6.7 |
| 4/8 | default | 43.2 [42.9-43.5] | 23.1 [22.6-23.6] | 7.1 |
| 4/8 | static 4096 | 68.3 [48.8-70.7] | 43.8 [39.0-48.1] | 6.5 |
| 4/8 | autownd 100 | 65.8 [63.4-71.2] | 40.5 [38.8-43.9] | 7.4 |
| 8/16 | default | 43.2 [42.9-43.5] | 23.4 [22.7-23.7] | 7.1 |
| 8/16 | static 4096 | 63.9 [58.8-67.3] | 47.7 [41.5-49.5] | 7.5 |
| 8/16 | autownd 100 | 66.7 [63.6-69.7] | 45.1 [42.2-46.8] | 7.6 |

Reading: after the TX-queue fix, larger buffers are safe (no collapse) and, **together with** larger windows, lift the former ~47 Mbit ceiling to 64-68 Mbit (+55-65% over the 2 MiB/default row at 0% loss, +75-100% at 1% loss). Windows alone or buffers alone do not help: the limit was the product of both. Static 4096 has higher variance (p10 49 vs 64 at 4/8); autownd was tighter. 4 MiB vs 8 MiB buffers differ by less than the noise, so 4/8 is the candidate; peak RSS for these settings is NOT yet measured (DE1-equivalent run pending). CPU per Gbit is unchanged (6.5-7.6).

## 2.2 20 ms download regression: root cause found (10 reps each, 100 Mbit/s, rtt 20, loss 0)
base 91.3 [91.2-91.4] Mbps; new defaults 89.7 [89.4-90.3] (-1.7%, consistent, not noise); new with old client windows 91.3. Isolation (`reg20b.jsonl`): client `rcvwnd` 1024 -> 89.8; 768 -> 91.3; 512 -> 91.3; client `sndwnd` has no effect on download. Jitter on/off is irrelevant. Cause: the larger advertised client receive window lets the server keep up to 1024 segments in flight on a path whose BDP is ~190 segments, building queue at the bottleneck. Action: client default `rcvwnd` must not exceed 768; the upload gain comes from `sndwnd` 512 and is unaffected. (Config change pending; adaptive sizing is the proper fix for high RTT.)

## 2.3 Retransmissions and shaper drops (investigation)
The 758 shaper drops / 5 280 retransmitted segments seen earlier were one run of a 100 Mbit target on a 100 Mbit link (6% retransmits). Controlled runs (4-10 reps, `overshoot*.jsonl`, `resend.jsonl`): retransmit ratio is 4-5% when the window target is at/under capacity (autownd 25/50 on 100 Mbit: 4.1% / 4.4%) and 16-23% when it is not or when the link is 40 Mbit, **including cells with zero shaper drops**, so most retransmits are timer-driven, not queue overflow. Fast-resend threshold (0/2/4/8) and reordering (jitter 0 vs 10 ms) changed neither goodput nor retransmit ratio (32 cells x 4 reps): the mechanism is unpaced sending without congestion control (RTT inflates past the RTO at a bottleneck smaller than window/RTT). Goodput on a 40 Mbit link plateaued at ~30 Mbit regardless of window/target (retransmit waste ~15%).
Mitigation implemented, opt-in: `network.pace_mbps` (sender pacer, `internal/socket/pacer.go`, unit-tested for rate and bounded idle credit). Its effect on the real path is measured in `lab/exp-pace.sh` (results below when run).

## 2.4 Interoperability, real path, sha256-verified (rtt 50, loss 0.5, 4 flows x 32 MiB each way)
| client -> server | up Mbps | down Mbps | failures |
|---|---|---|---|
| base -> base | 16.6 | 47.8 | 0 |
| base -> new | 16.5 | 47.4 | 0 |
| new -> base | 48.1 | 61.7 | 0 |
| new -> new | 47.7 | 63.3 | 0 |
| new (connect_ack) -> new | 47.3 | 62.2 | 0 |
| base -> new (server config has connect_ack) | 16.3 | 48.1 | 0 |
| **new (connect_ack) -> base** | - | - | **4/4 fail** (expected: old servers reject PTCPA; opt-in, documented) |
New client gains work against an unmodified old server. Replay-guard/aes-gcm/autownd combinations: `lab/interop2.sh` written, not yet run.

## 2.5 Security evidence: see `docs/SECURITY.md` (unit tests; replay finding + opt-in guard).

## 2.6 WireGuard over the UDP forward (the production use) — see `docs/bench/2026-12-08/wg-campaign.jsonl` and the vpn-infrastructure benchmark note.
Finding: production already carries WireGuard through paqet's UDP forward (`forward: protocol: udp`), not SOCKS5. Datagram boundaries survive because smux v1.5.53 `Read` returns data from one received frame at a time and the forwarder writes one datagram per `Write`; this holds only while the read buffer (4 KiB) exceeds the datagram. Delivery is reliable and ordered (head-of-line blocking under loss), unlike native UDP.

### 2.6.1 Campaign 2 (`wg-campaign2.jsonl`, 3 reps, rtt 93 ms, 100 Mbit, WG inside the tunnel; medians)
Prod binary (alpha.21) vs new binary on the live KCP config, plus buffer / replay-guard / GCM variants.

| Config | loss | TCP down x1 / x4 (Mbps) | TCP up x1 / x4 | CPU s/Gbit cli / srv (down) | UDP loss % | p99 RTT ms |
|---|---|---|---|---|---|---|
| prod-bin-prod-cfg | 0 | 49.6 / 52.7 | 50.1 / 56.6 | 13.8 / 11.9 | 0 | 99 |
| new-bin-prod-cfg | 0 | 51.4 / 48.5 | 55.0 / 51.1 | 15.0 / 12.2 | 0 | 99 |
| new + buf4 (4/8 MiB) | 0 | 47.4 / 56.2 | 47.8 / 55.6 | 15.3 / 14.0 | 0 | 98 |
| new + replay_guard | 0 | 50.2 / 52.6 | 52.6 / 53.5 | 14.9 / 12.2 | 0 | 99 |
| new + aes-128-gcm | 0 | 48.0 / 49.1 | 50.6 / 49.9 | 14.6 / 11.6 | 0 | 98 |
| prod-bin-prod-cfg | 1% | 31.7 / 27.3 | 30.3 / 31.6 | 12.6 / 12.9 | 2.8 | 304 |
| new-bin-prod-cfg | 1% | 32.1 / 32.5 | 30.5 / 28.8 | 14.7 / 14.0 | 3.6 | 318 |
| new + buf4 | 1% | 39.4 / 39.7 | 37.9 / 39.1 | 12.5 / 13.3 | 3.5 | 279 |
| new + replay_guard | 1% | 32.6 / 32.8 | 31.5 / 29.0 | 13.3 / 13.2 | 3.7 | 322 |
| new + aes-128-gcm | 1% | 32.6 / 31.3 | 30.2 / 31.4 | 13.3 / 12.9 | 3.6 | 287 |

Findings (n=3, so differences under ~10% are within noise; run-to-run spread is not yet quantified):
- Zero failures, zero datagram-boundary violations, zero reordering in all 30 runs; handshake ok in all (rows print `.19` without a leading zero, which is invalid JSON; the analysis skips them).
- New binary on the production config is indistinguishable from the production binary for the WG workload. No benefit demonstrated, no regression demonstrated.
- `replay_guard` and `aes-128-gcm` showed no measurable throughput or CPU cost here. The CPU figure is whole-process s/Gbit on the lab host and is dominated by pcap/syscall work.
- Larger stream/smux buffers (buf4) look better at 1% loss (about 39 vs 32 Mbps) but this is one config at n=3 and is not adopted without more reps.
- At 1% loss UDP datagram loss is 2.8-3.7% in tunnel (forwarder channel overflow plus HOL stalls), higher than native UDP's 1-2%: reliable-ordered carriage turns WG's loss-tolerance into stalls.
- **Not trustworthy:** the `rss-peak-kb` rows are identical for every config (30.7 / 36.4 MB). Cause found: `lab.sh` teardown did not match `paqet-prod`, so 7 idle prod client/server pairs from earlier runs stayed alive and `pgrep | head -1` read the oldest pair every time. No RSS conclusion is drawn from campaign 2. The leftover idle processes (about 26 MB RSS each, no traffic) were also present during later prod-binary runs; their effect on goodput is expected to be small but is not measured. Both scripts are fixed in the next commit; RSS will be re-measured in the DE1-equivalent run. DE1 live RSS is 21 MB.

## 2.7 DE1-equivalent lab (`de1-equiv.jsonl`, `de1-equiv-prod.jsonl`; driver `lab/de1-campaign.sh`)
Server in a container limited to 2 CPUs / 2 GiB (swap off) with a competing 0.4-CPU / 400 MB burner inside the same cgroup; client and sink in separate cgroups on an isolated docker bridge; netem on paqet's frames only (100 Mbit each way, 1 ms jitter); SOCKS5 load, 4 streams x 32 MiB, 3 reps per cell, sha256 verified. "prod-cfg" = production windows 2048/2048, mtu 1400 (mode fast, not the exact live manual params). Medians; whole-run process CPU per Gbit moved, client / server.

| RTT | Variant | Down Mbps | Up Mbps | CPU s/Gbit down (cli/srv) | Peak RSS MB (cli/srv) | Failures |
|---|---|---|---|---|---|---|
| 20 | prod binary, prod cfg | 2.4 | 0 | 12.0 / 8.3 | 25 / 30 | **12/12 down, 12/12 up** |
| 20 | new binary, prod cfg | 87.4 | 88.2 | 6.0 / 2.5 | 41 / 44 | 0 |
| 20 | new binary, new defaults | 90.8 | 91.7 | 6.0 / 2.4 | 32 / 39 | 0 |
| 93 | prod binary, prod cfg | 11.4 | 0 | 7.6 / 3.7 | 26 / 32 | **12/12 down, 12/12 up** |
| 93 | new binary, prod cfg | 88.2 | 88.4 | 6.0 / 2.4 | 40 / 43 | 0 |
| 93 | new binary, new defaults | 90.2 | **51.4** | 6.0 / 2.3 | 33 / 40 | 0 |

- No CPU throttling (cgroup `nr_throttled` = 0), no TX-queue drops, 22 goroutines, 2-5 GC cycles per run, fds 12-13 in every new-binary run. 2 GiB is not a constraint: peak RSS is 44 MB.
- **The production binary fails every 4-stream transfer here** with `send: No buffer space available` (`pcap_sendpacket` ENOBUFS treated as fatal; same defect as the large-buffer collapse fixed by `internal/socket/txerr.go`). Cause confirmed from the server log. Caveat: the lab's veth has a 1000-packet TX queue, a real NIC's behaviour differs, and the live DE1 client has run for weeks, so this shows exposure to burst load rather than a certain production failure. Its WG-tunnel runs (2.6) worked because WG traffic stays well below the queue limit.
- **Defect in the new defaults, found here:** client `sndwnd` 512 caps upload at 51 Mbps at 93 ms RTT versus 88 with 2048 (window x MTU / RTT = 512 x 1400 x 8 / 0.093 = 62 Mbps ceiling). The earlier conclusion that client sndwnd is irrelevant came from download-direction tests and is wrong for uploads. Action: raise client `sndwnd` default (>= 1024) and re-validate together with the `rcvwnd` <= 768 fix from 2.2.
- Syscall (strace) profile: first attempt produced empty files (containers lacked SYS_PTRACE); capability added, re-run pending.
- Limits: 3 reps; lab host carries unrelated load (load average 5-8); SOCKS5 workload, not WG; production-parity config is approximate.

## 2.8 Defaults decision (`final2.jsonl`: 4 configs x RTT 20/100/200/300 x loss 0/1 x dir, 4 reps; `final3.jsonl`: 6-rep confirmation)
Median Mbps, 100 Mbit link, 1 stream, sha256-verified, 0 failures in all 256 + 72 transfers. base = master, cur = previous new defaults (client snd 512 / rcv 1024).

| RTT / loss / dir | base | cur (512/1024) | snd1024 rcv768 | snd2048 rcv768 | snd1024 rcv1024 (chosen) |
|---|---|---|---|---|---|
| 20 / 0 / down | 89.8 | 86.5 | 89.2 | 90.0 | 85.9 |
| 20 / 0 / up | 44.4 | 89.7 | 86.2 | 86.4 | 86.6 |
| 100 / 0 / down | 43.3 | 69.3 | 61.6 | 62.2 | 69.1 |
| 100 / 0 / up | 10.8 | 42.8 | 71.2 | 68.3 | 70.6 |
| 200 / 0 / down | 22.3 | 39.5 | 32.3 | 32.6 | n/a |
| 200 / 0 / up | 5.6 | 22.1 | 39.6 | 38.6 | n/a |
| 300 / 0 / up | 3.8 | 14.9 | 26.4 | 27.1 | n/a |
| 100 / 1% / up | 7.7 | 24.1 | 39.8 | 39.0 | n/a |

Decision: client `sndwnd` 512 -> **1024**, client `rcvwnd` stays **1024**. Upload at 100 ms improves 42.9 -> 70.6 Mbps (6.5x over master's 10.8) and nothing else changes. The rcvwnd <= 768 idea from 2.2 is rejected: it recovers the 20 ms download (89.2) but costs 8-10% of high-RTT download (61.6 vs 69.3 at 100 ms, 32.3 vs 39.5 at 200 ms). Accepted trade-off: 20 ms, 0%-loss download is about 4% below master (85.9 vs 89.8); every other measured cell is equal or better, most by large margins. The server default is unchanged. Autownd stays opt-in. 2048 windows bring nothing over 1024 at <= 100 Mbit and double worst-case buffering.

## 2.9 Profiling, cipher cost, PGO (lab: netns, 1 Gbit, 20 ms, 4-stream download, new binary, cores 12-19)
Raw: `docs/bench/2026-12-08/profiles/` (pprof protos + top lists), `strace-server-new-rtt93-down.txt`, `crypto-cost.jsonl`, `pgo.jsonl`.

**CPU profile (20 s, saturating, ~425 Mbps goodput on one KCP session):**
- Server (sender): 76% in kcp `sendWorker`; **40% inside `pcap_sendpacket` (cgo, one syscall per packet)**, 24% AES-CFB `Encrypt`, 9% reading the destination socket. Client (receiver): 25% `Decrypt`, 17% pcap read, 22% writing to the SOCKS socket.
- Syscalls (strace -c, 25 s, server, 93 ms, 100 Mbit; strace inflates time): 130,688 `sendto` (one per packet, no batching), 81,947 `nanosleep` (KCP update timers), 11,139 `futex`. The per-packet send is the structural cost; goroutine count stays at 22 and GC is negligible (2-5 cycles per run).
- **AF_PACKET: not implemented, so not benchmarked.** libpcap's Linux send path is already a `send` on a packet socket; replacing it removes only the cgo transition, which is small next to the syscall itself. A real gain needs batching (`sendmmsg` or a TX ring), a larger change that is not attempted without the soak harness in place. Open item.

**Cipher cost (3 reps, 1 Gbit, 4 streams x 256 MiB; medians):**

| block | Mbps | CPU s/Gbit cli / srv |
|---|---|---|
| aes (CFB + CRC32, unauthenticated; default) | 425 | 1.43 / 1.91 |
| aes-128-gcm (AEAD) | 454 | 1.21 / 1.46 |
| none (lab only) | 457 | 1.16 / 1.37 |

GCM is the cheapest real cipher (about 24% less server CPU than the default) and adds authentication, so it fixes the tamper gap in `docs/SECURITY.md` at no throughput cost. It is not wire compatible: both ends must switch together, so it stays opt-in and needs a coordinated cutover. With only 3 reps the exact percentages are rough; the direction is consistent across all three.

**PGO (6 interleaved reps, profile merged from the runs above, same source and flags otherwise):** goodput 420-430 vs 420-430 Mbps; CPU s/Gbit cli 1.41 vs 1.41, srv 1.91 vs 1.86 (-2.6%, inside run-to-run noise). **Rejected**: no measurable benefit, extra build step and a profile file to maintain.

## 2.10 Reliability scenarios (`lab/scenarios.sh`, new binary with current defaults, real pcap path, sha256-verified; raw: `scenarios.raw.txt`, `scenarios-interrupt.jsonl`, `scen/*.timeline`)
Single runs per scenario (not repeated): treat as pass/fail evidence, not statistics.

| Scenario | Result |
|---|---|
| Concurrent users, 8 / 32 / 128 streams, 50 ms, 0.2% loss, 40 s | 165 / 168 / 256 transfers, 0 failures, ~66 Mbps aggregate, setup p99 4-9 ms; server RSS 43-51 MB, 20 goroutines, 11 fds |
| Burst: 128 streams x 1 MiB after 8 s idle, x5 | 640/640 ok, ~66 Mbps |
| Idle 5 min, probe every minute | probes succeed, p99 73-101 ms; session stays up |
| Slow / lossy links (300 ms 2% 2 Mbit; 150 ms 1% 5 Mbit) | 0 failures |
| **Slow: 400 ms, 5% loss, 1 Mbit, download** | **3 of 4 transfers failed**, upload on the same link 4/4 ok. Most likely the load tool's per-operation timeout rather than a stall: 2 conns x 2 MiB at the observed 0.44 Mbps needs about 76 s against the 53 s allowed (`opTimeout`), but this was not re-run with a longer timeout, so it is unconfirmed |
| Route change (RTT 50 -> 250 ms + 2% loss -> 20 ms) | 197/197 ok |
| Link flap (client interface down 4 s) | 348 ok, 3 failed (streams in flight); one session recovery |
| Server restart mid-load | 377 ok, 4 failed (streams in flight); client re-established (recoveries = 1) |
| Integrity: 4 x 64 MiB x 2 each way, 80 ms, 1% loss, 8 ms jitter | 16/16 sha256 ok (down 46.7 Mbps, up 27.5) |
| Leak: 3 x 60 s of 32-stream churn, 20 s idle between | server RSS 45.3 / 46.2 / 46.2 MB, client 39.3 / 39.4 / 39.5 MB; goroutines 20/21 and fds 11/12 constant. No leak signal over ~4 minutes (a 72 h soak is the real test) |

**Outages (network blackholed with netem loss 100%, 5 / 20 / 60 s, under 4-stream load + 250 ms probe):**

| Outage | Probes completed after link returns | Streams failed | Session recoveries |
|---|---|---|---|
| 5 s | 0.4 s | 0 / 433 | 0 |
| 20 s | 0.5 s | 8 / 440 | +2 |
| 60 s | 0.4 s | 24 / 445 | +4 |

Within 5 s the session survives untouched; beyond that streams in flight are killed and the session is rebuilt, after which new traffic flows within about half a second. Failed streams are the ones that were active when the session was torn down (user-visible as a reset connection).

**Method correction:** my first outage run injected the blackhole with an iptables OUTPUT DROP. pcap injection bypasses netfilter, so nothing was blocked and that run reported "0 failures" meaninglessly. Those rows (visible in `scenarios.raw.txt`) are void; the table above is from the corrected netem-based run. The first run also stopped probing before the 60 s outage ended; the corrected run probes for outage + 50 s.

## 2.11 Replay guard / connect_ack / autownd interop and TCP-flags resend (`interop2.jsonl`, `tcpf.txt`)
**Interop with `replay_guard` on the server (rtt 50, 0.5% loss, 4 x 32 MiB each way, sha256):** 8/8 combinations, 0 failures.

| Client -> server | Up Mbps | Down Mbps |
|---|---|---|
| master client -> new server + guard | 16.9 | 47.8 |
| new client -> new server + guard | 47.3 | 62.5 |
| new client + connect_ack -> new server + guard | 47.1 | 61.2 |
| new client + autownd -> new server + autownd + guard | 56.4 | 63.7 |

An unmodified master client works against a guarded new server, so the guard is backward compatible with old clients (it only tracks conv ids). Single run per row.

**TCP-flags resend after server restart** (client requests flags `SA`; server restarted at t=12 s under load): steady state is 100% `S.` (requested flags). After the restart the first bucket after recovery contained 13 packets with the default flags (`P.`) against 538 with the requested flags, then 100% requested flags again. So the per-client flag map is re-learned after a restart: a small leak of default-flag packets (13) at recovery, no persistent loss of the setting. In that run 2 of 402 transfers failed (in-flight streams at the restart) and traffic was down for about 10 s while the session re-established.

# Part 1 (first tranche, in-process emulator; superseded where Part 2 has real-path data)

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


# Part 3: exit selection, macOS client, DE1 canary (2026-12-09; newer than the RC)

## 3.1 Exit selection (`docs/EXITS.md`)
Per-stream, server-side exits (`PTCPX`), authorised list (`PEXITS`), `auto` failover, egress denylist, stream cap, client control socket and per-connection SOCKS override. Lab e2e over the real pcap path (`lab/exits-e2e.sh`, `docs/bench/2026-12-09/exits-e2e-*.json`): **22/22 pass**: authorised list without upstream addresses; unknown exit rejected; new connections follow the changed exit while existing ones keep theirs; `reset` closes them; per-connection override independent of the global choice; loopback/`localhost` refused through every exit; `max_streams=8` enforced (6 of 14 refused) and capacity returns; `deny_private` refuses RFC1918; session recovers after server restart with the exit retained.

## 3.2 DE1 envelope: 2 GB vs 4 GB (`de1x-2g-vs-4g.jsonl`, 3 reps per cell, cores 8-11, separate containers; 2 vCPU either way, canary build, aes-128-gcm, jitter 1 ms, 100 Mbit)
Goodput mean over 3 reps (min-max): 2 GB: 90.0 [89.4-90.9] / 89.7 [89.6-89.9] down/up at 20 ms; 90.0 [89.8-90.4] / 89.9 [89.8-89.9] at 93 ms. 4 GB: 90.2 / 89.9 at 20 ms; 89.9 / 89.8 at 93 ms. **No difference** between 2 GB and 4 GB. Server CPU 2.0 s/Gbit (download) and 5.0 s/Gbit (upload); client 4.6 / 2.1; peak RSS 40 MB server, 36 MB client; zero CPU-throttle periods. Memory is not the constraint; 2 vCPU is. The earlier 2 GB results (2.7) remain the conservative profile.

## 3.3 Allocation, mutex and block profiles; AF_PACKET decision (`prof2-x2.txt`, `profiles/`; 100 Mbit, 93 ms, 2 streams down)
- Allocations (sampled): ~46 MB client / ~28 MB server over the window, dominated by kcp-go internals (`parse_data`, `segmentHeap.Pop`, `sendQueue.push`); our code: `socket.RecvHandle.Read` 24% of client allocations, `SendHandle.Write` 16% of server allocations (per-packet buffers). Candidate for pooling; not worth it at current rates.
- Mutex contention: **112 µs (client) and 349 µs (server) in total**, all inside libpcap wait. Block profile: only idle waits (`selectgo`, `Cond.Wait`). **No lock contention to fix.**
- AF_PACKET/`sendmmsg`: **deferred.** `pcap_sendpacket` is ~40% of server CPU (2.9) = ~0.8 CPU-s per Gbit, i.e. ~0.07 core at 90 Mbit. Batching cannot matter at the rates this transport carries here; revisit only for multi-hundred-Mbit servers.

## 3.4 FEC
Lab: 93 ms RTT, 100 Mbit, 4-stream 128 MiB-per-stream download, canary build, aes-128-gcm, windows 1024, 3 reps per cell (`fec.jsonl`, cores 2-5). Both ends must use the same `dshard/pshard` (wire-incompatible).

- loss 0.2% 10-1  n=3 goodput 80.2 [80.2-80.3] retrans 1.1% srvCPU 1.9 s/Gbit fail=0
- loss 0.2% 10-3  n=3 goodput 69.7 [69.7-69.7] retrans 0.0% srvCPU 2.2 s/Gbit fail=0
- loss 0.2% 5-2   n=3 goodput 64.8 [64.8-64.8] retrans 0.0% srvCPU 2.2 s/Gbit fail=0
- loss 0.2% none  n=3 goodput 55.3 [54.9-55.4] retrans 10.6% srvCPU 1.9 s/Gbit fail=0
- loss 1% 10-1  n=3 goodput 61.9 [61.2-62.8] retrans 9.8% srvCPU 2.0 s/Gbit fail=0
- loss 1% 10-3  n=3 goodput 70.2 [70.1-70.3] retrans 0.1% srvCPU 2.1 s/Gbit fail=0
- loss 1% 5-2   n=3 goodput 64.7 [64.5-65.0] retrans 0.5% srvCPU 2.2 s/Gbit fail=0
- loss 1% none  n=3 goodput 47.4 [47.4-47.5] retrans 10.0% srvCPU 1.9 s/Gbit fail=0
- loss 3% 10-1  n=3 goodput 48.5 [48.2-49.0] retrans 12.6% srvCPU 2.1 s/Gbit fail=0
- loss 3% 10-3  n=3 goodput 67.8 [66.9-68.7] retrans 2.7% srvCPU 2.1 s/Gbit fail=0
- loss 3% 5-2   n=3 goodput 57.4 [57.2-57.7] retrans 7.3% srvCPU 2.3 s/Gbit fail=0
- loss 3% none  n=3 goodput 38.6 [38.1-39.0] retrans 18.0% srvCPU 2.1 s/Gbit fail=0

Reading: with loss >= 1%, `10-3` (30% parity) lifts goodput by +48% (1%) and +76% (3%) and nearly eliminates retransmits, but caps goodput near 70 of 100 Mbit because parity consumes the link; at 0.2% loss `10-1` (10% overhead) is best (+45%) while `10-3` is +26%. `10-1` is poor at >= 1% (49 Mbit at 3%). CPU is unchanged (~2 s/Gbit). **Decision: FEC stays off by default** (30% bandwidth tax on clean paths, wire-incompatible, loss on the real path is unmeasured); recommended opt-in for measured loss >= 1% is `10-3`, for ~0.2% `10-1`. Narrow evidence: one RTT, one direction, 3 reps, no jitter profile beyond 1 ms.

## 3.5 Slow-link cell re-run (`slowlink-400ms-5pct-1mbit.jsonl`; 400 ms, 5% loss, 1 Mbit, 2 conns, 2 reps)
512 KiB per connection (needs ~19 s, allowed 47 s): **8/8 transfers ok** (down 0.27-0.43 Mbit, up 0.50-0.83 Mbit). 2 MiB per connection (needs ~76 s at ~0.44 Mbit, allowed 53 s): up fails twice at 53.2 s (**the tool timeout**), down passed once (51.4 s, just under) and failed once at **13.95 s with 192 KiB moved, which is earlier than any timeout and remains unexplained**. Conclusion: mostly a load-tool timeout; one residual early failure under 5% loss at 400 ms needs a longer run with logs.

## 3.6 DE1 canary deployment (isolated; details in vpn-infrastructure `docs/runbooks/paqetiyoos-mac-canary.md`)
Applied with approval: unit + user + 3 port-scoped iptables lines (verified diff), key root-0600; all 11 customer/live units active before and after; routes/rules unchanged. Defect found and fixed: unit lacked `AF_NETLINK` (service crash-looped ~40 s before the fix).

## 3.7 Soak (unchanged by any of the above; separate cores/containers)
`EARLY TERMINATED BY OWNER` at 9.04 h of 72 h (80 cycles) on 2026-12-09 17:24 UTC - **NOT PASSED**, not a 72 h validation. Final report: 146 714 transfers ok, 200 failed (all in injected-fault cycles), none in clean cycles, no failed post-injection health transfer, no process deaths, client goroutine slope 0.012/h (the earlier 0.52/h warning did not persist), stable RSS, 0 TX-queue drops, 0 CPU-throttle periods. The differential pprof reproduction (28 session recoveries, 746 retransmits) found no client goroutine leak. Archive with checksums: `docs/bench/2026-12-09/soak-early-termination/`. It tested `v1.1.0-rc.1`, not the macOS canary line.
