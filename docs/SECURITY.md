# Security review: encryption, nonces, replay, tampering

Evidence: `internal/tnet/kcp/security_test.go`, `internal/tnet/kcp/replay_test.go` (run `go test ./internal/tnet/kcp -run 'Duplicated|Tampered|CrossSession|Nonces|ReplayGuard' -v`).
Scope: the KCP layer as used by paqet (kcp-go v5.7.8 with `third_party/kcp-go/PATCH.diff`) with the shipped `block` options. Not a formal audit.

## Cipher modes
| `block` | construction | integrity | notes |
|---|---|---|---|
| `aes` (default), `aes-128`, `aes-192`, others except below | per-packet random 16 B nonce + CRC32, CFB | CRC32 only — **no authentication** | A CRC is not a MAC; an active attacker who can modify packets in flight is not stopped by cryptography. Random corruption is rejected. |
| `aes-128-gcm` | AES-GCM AEAD, random 12 B nonce per datagram | authenticated | Recommended where the threat model includes an active on-path attacker. Opt-in (`kcp.block: aes-128-gcm`); **both ends must change together** (not wire compatible with `aes`). |
| `none`, `null`, `xor` | none / trivial | none | Not for production. |

Key derivation: `pbkdf2(sha256, 100k iterations, salt="paqet")` of the shared `key`. The salt is constant, so a weak shared key can be brute-forced offline from a captured packet; use a high-entropy key (`paqet secret`).

## Measured results
| Test | aes (CFB+CRC32) | aes-128-gcm |
|---|---|---|
| Every datagram duplicated: stream integrity | pass (1 MiB identical) | pass |
| 1 in 7 datagrams bit-flipped: stream integrity | pass (corrupt packets dropped, retransmitted) | pass |
| Nonce uniqueness over ~6.5k datagrams (8 MiB transfer) | all unique (16 B) | all unique (12 B) |
| **Replay of a recorded session from a new source socket** (guard off) | **stream re-delivered** | **stream re-delivered** |
| Same, with `kcp.replay_guard: true` | rejected | rejected |

### Replay (finding)
Neither cipher binds a datagram to a session lifetime. A captured session replayed from any source address makes the server create a new KCP session and re-deliver the recorded smux streams, including the TCP connect target, so the server would repeat the recorded outbound connection and payload. Impact depends on payload semantics (idempotent GETs vs. state-changing requests). Because the transport is raw TCP frames, source addresses are trivially spoofed.

Mitigation shipped (opt-in, wire-compatible): `kcp.replay_guard: true` on the **server**. The server remembers the random 32-bit KCP conversation ID of every accepted session for 1 h (max 65 536 entries, oldest evicted) and refuses a second session with the same ID. Honest clients never reuse a conv. Costs: ~3 MB RAM; false-reject chance for an honest new session ≈ 65536/2^32 = 1.5e-5 (client retries). Limits: it does not stop replay of the *ongoing* session's packets (KCP already dedups those, see the duplication test), replays after the 1 h TTL or after a server restart (cache is memory-only), or an attacker who rewrites the conv field (not possible under GCM without the key; with unauthenticated CFB+CRC32 it is theoretically possible and was not tested). Counter: `paqet_replay_rejected_sessions_total`.

### Nonce collision bound (GCM)
kcp-go draws the 96-bit nonce from a CSPRNG for every datagram, under one long-lived key. Collision probability after n datagrams is about n²/2^97: n = 2^32 (≈ 4.3 G datagrams) gives ~2^-33. At 100 Mbit/s of 1350 B datagrams (~9 k/s) 2^32 datagrams take ~5.5 days of saturated traffic; at the DE1 lab rates it is longer. Rotate `key` (and restart both ends) at least every few days if the link is saturated continuously.

### Not tested
CFB bit-flip malleability with a forged CRC (reasoned, not demonstrated), traffic analysis (fixed header patterns are inherent to the fake-TCP design), key-compromise scenarios.
