# Paqetiyoos Packet-Capture Acceptance Test Plan

**Scope:** Bounded packet capture on the MacBook's physical interfaces (en0, etc.) during controlled Paqetiyoos connection to DE1 canary (port 47731, exit gb3 = 198.244.252.13 GB).

**Requirement:** Zero unauthorized outbound packets observed within the defined threat model and tested scenarios.

**Prerequisites:**
- Paqetiyoos connected through DE1 canary (exit gb3, 198.244.252.13)
- Raya (other VPN) disconnected
- `sudo -n tcpdump` available (passwordless)
- Test endpoints: ipinfo.io (exit IP check), 1.1.1.1:443 (TCP control), 1.1.1.1:53 (DNS), Cloudflare trace

---

## How to run packet capture

```bash
# Start capture on physical interface en0 (replace with actual interface)
sudo tcpdump -i en0 -n -s0 -w /tmp/paqet-test-<scenario>.pcap &
TCPDUMP_PID=$!

# Run the test traffic...

# Stop capture after test duration
kill $TCPDUMP_PID

# Analyze: list all unique destination IPs and ports
tcpdump -r /tmp/paqet-test-<scenario>.pcap -n -tttt | \
  awk '{print $3, $4}' | \
  grep -v '127.0.0.1\|224.0.0.0\|239.0.0.0\|ff02::' | \
  sort | uniq -c | sort -rn
```

**Permitted destinations** (everything else is a leak):
- `130.185.120.126:47731` — DE1 canary server (Paqetiyoos transport)
- `198.244.252.13:443` — exit proxy (gb3) for HTTPS
- Any IP in `always_direct` list (LAN, Homelab, Raya, SSH hosts)
- `192.168.100.0/24` — local LAN
- Link-local / multicast (DHCP, mDNS, etc.)

**Prohibited destinations** (any = leak):
- Any public IP not in the permitted list, on en0 (physical interface)
- DNS (port 53) to any resolver other than through the tunnel
- IPv6 traffic on physical interface
- UDP/QUIC to public destinations

---

## Test 1: Normal connection

**Before:** Start tcpdump on en0 for 30 seconds while Paqetiyoos is connected and idle.

**Expected allowed traffic:**
- `130.185.120.126:47731` — Paqetiyoos transport KCP keepalives
- Periodic probe traffic to exit IP services (through tunnel)

**Expected blocked (zero packets):**
- Any public IP on en0 other than DE1 server
- IPv6 on en0
- UDP port 53 on en0

**Verdict:** PASS if only DE1 transport + tunnel-protected probes observed on en0.

---

## Test 2: IPv4 traffic

**Before:** Start tcpdump. Run `curl https://ipinfo.io/json` through the tunnel.

**Expected allowed traffic:**
- `130.185.120.126:47731` — tunnel transport
- `198.244.252.13:443` — exit proxy (observed exit IP)

**Expected blocked:**
- Direct connection to ipinfo.io on en0 (should not see en0 → ipinfo.io)
- Any other public IPv4 on en0

**Verdict:** PASS if IPv4 traffic only appears via tunnel (DE1 server → exit proxy), never direct on en0.

---

## Test 3: IPv6 traffic

**Before:** Start tcpdump on en0 for IPv6 (`ip6`). Run `curl -6 --max-time 5 https://[2606:4700:4700::1111]/`.

**Expected allowed traffic:** Zero IPv6 packets on en0.

**Expected blocked:** Any IPv6 packet on en0 = LEAK.

**Verdict:** PASS if zero IPv6 packets observed on en0.

---

## Test 4: DNS traffic

**Before:** Start tcpdump. Run `dig example.com @1.1.1.1` and `dig example.com` (system resolver).

**Expected allowed traffic:**
- DNS queries through the tunnel only (DE1 server → exit proxy)
- No DNS port 53 packets on en0 physical interface

**Expected blocked:**
- UDP/TCP port 53 to any resolver on en0 = LEAK

**Verdict:** PASS if zero port-53 packets on en0 physical interface.

---

## Test 5: Encrypted DNS routing (DoH)

**Before:** Start tcpdump. Configure InternationalDNS to a DoH endpoint and run a DNS query.

**Expected allowed traffic:** DoH traffic through tunnel only.

**Expected blocked:** DoH traffic direct on en0 = LEAK.

---

## Test 6: UDP and QUIC

**Before:** Start tcpdump on en0. Run:
- `nc -u -w 3 1.1.1.1 53` (UDP DNS)
- `nc -u -w 3 1.1.1.1 443` (QUIC/UDP 443)
- Visit an HTTP/3 site in a browser

**Expected allowed traffic:** Zero UDP packets on en0 to public destinations.

**Expected blocked:**
- Any UDP packet on en0 = LEAK (transport is TCP-only)

**Verdict:** PASS if zero UDP packets on en0 to public destinations.

---

## Test 7: WebRTC/STUN public-IP exposure

**Before:** Start tcpdump on en0. Open a WebRTC test page (e.g., https://browserleaks.com/webrtc) in a browser.

**Expected allowed traffic:** Zero STUN (UDP 3478) packets on en0.

**Expected blocked:**
- STUN packets on en0 = LEAK (would expose real public IP)

**Verdict:** PASS if zero STUN/UDP packets on en0.

---

## Test 8: Transport crash

**Before:** Start tcpdump. Kill the engine process (`paqetiyoos run`). Wait 10 seconds. Generate test traffic (`curl https://ipinfo.io/json`).

**Expected behavior:**
- Kill switch blocks all non-tunnel traffic
- Connection fails (no direct fallback)
- Zero packets on en0 to public destinations during the outage

**Verdict:** PASS if zero unauthorized packets on en0 during transport crash.

---

## Test 9: Routing-engine crash

**Before:** Start tcpdump. Kill sing-box. Wait 10 seconds. Generate test traffic.

**Expected behavior:**
- Kill switch blocks traffic
- Zero packets on en0 to public destinations

**Verdict:** PASS if zero unauthorized packets on en0 during routing-engine crash.

---

## Test 10: Privileged-helper crash

**Before:** Start tcpdump. Kill the helper (`paqetiyoos-helper`). Wait 10 seconds. Generate test traffic.

**Expected behavior:**
- In Lockdown: PF anchor persists (kill switch stays active), zero packets on en0
- In Smart/Strict: depends on mode, but no silent direct fallback

**Verdict:** PASS if no direct fallback observed on en0.

---

## Test 11: Application termination

**Before:** Start tcpdump. Quit Paqetiyoos.app (with "Disconnect when quitting" enabled). Wait 10 seconds.

**Expected behavior:**
- Tunnel torn down, PF anchor cleared
- Networking restored to pre-VPN state
- No packets on en0 from Paqetiyoos processes after quit

**Verdict:** PASS if Paqetiyoos-related traffic stops after quit.

---

## Test 12: DE1 canary failure

**Before:** Start tcpdump. Block the DE1 server (or stop the canary). Generate test traffic.

**Expected behavior:**
- Kill switch prevents direct fallback
- Connection fails closed
- Zero packets on en0 to public destinations

**Verdict:** PASS if zero unauthorized packets on en0 during DE1 failure.

---

## Test 13: Reconnection

**Before:** Start tcpdump. Toggle disconnect, then reconnect. Wait for connection to establish.

**Expected behavior:**
- New tunnel established
- Traffic flows through tunnel only
- No direct traffic on en0 during reconnection window

**Verdict:** PASS if zero unauthorized packets on en0 during reconnection.

---

## Test 14: Wi-Fi / network-interface change

**Before:** Start tcpdump. Toggle Wi-Fi off/on or switch interfaces. Wait for reconnection.

**Expected behavior:**
- Kill switch stays active during interface change
- New tunnel established on new interface
- Zero direct traffic on any physical interface during transition

**Verdict:** PASS if zero unauthorized packets on any physical interface during network change.

---

## Test 15: Sleep/wake

**Before:** Start tcpdump. Put Mac to sleep, wake it up. Wait for reconnection.

**Expected behavior:**
- Kill switch persists through sleep/wake
- Tunnel re-established
- Zero direct traffic on en0 during/after wake

**Verdict:** PASS if zero unauthorized packets on en0 after sleep/wake.

---

## Test 16: Exit switching

**Before:** Start tcpdump. Switch exit from gb3 to gb2 (or de) with reset=true.

**Expected behavior (Strict/Lockdown):**
- Existing connections reset
- New connections use new exit
- Zero direct traffic on en0 during exit switch

**Expected behavior (Smart):**
- Existing connections keep old exit
- New connections use new exit
- Zero direct traffic on en0

**Verdict:** PASS if zero unauthorized packets on en0 during exit switch.

---

## Test 17: Existing connection behavior

**Before:** Start tcpdump. Establish a long-lived connection (e.g., streaming). Switch exit.

**Expected behavior (Strict/Lockdown):**
- Existing connection reset (stream closed)
- New connections use new exit

**Expected behavior (Smart):**
- Existing connection continues on old exit
- New connections use new exit

**Verdict:** PASS if no direct traffic on en0 in either mode.

---

## Test 18: Explicit disconnect

**Before:** Start tcpdump. Click Disconnect in the GUI. Wait 10 seconds.

**Expected behavior:**
- Tunnel torn down
- PF anchor cleared
- Networking restored to pre-VPN state
- Zero Paqetiyoos packets on en0 after disconnect

**Verdict:** PASS if Paqetiyoos traffic stops and no leak after disconnect.

---

## Test 19: Emergency recovery

**Before:** Start tcpdump. Run `install-helper.sh uninstall` (or Settings > Uninstall helper).

**Expected behavior:**
- Helper stopped, PF anchor cleared
- Networking restored as before Paqetiyoos was installed
- Zero Paqetiyoos-related packets on en0

**Verdict:** PASS if networking is fully restored and no Paqetiyoos packets remain.

---

## Test 20: Each privacy mode

**Smart Routing:**
- Iranian domains/IPs direct via LAN (permitted — intentional exception)
- International TCP through tunnel
- Zero international direct traffic on en0

**Strict Privacy:**
- No Iran split — all international traffic through tunnel
- Existing connections reset on exit change
- Zero unauthorized direct traffic on en0

**Lockdown:**
- Same as Strict + kill switch survives crashes
- Zero unauthorized direct traffic on en0 during helper/GUI/transport crashes

**Verdict:** PASS if each mode enforces its documented policy with zero leaks.

---

## Analysis checklist (for each pcap)

| Check | Command | Expected |
|-------|---------|----------|
| Unique destination IPs on en0 | `tcpdump -r file.pcap -n | awk '{print $3}' | sort -u` | Only DE1 server + tunnel-protected + LAN |
| UDP packets on en0 | `tcpdump -r file.pcap -n udp` | Zero to public destinations |
| IPv6 packets on en0 | `tcpdump -r file.pcap -n ip6` | Zero |
| DNS port 53 on en0 | `tcpdump -r file.pcap -n port 53` | Zero |
| TCP RST from en0 to server | `tcpdump -r file.pcap -n 'tcp[tcpflags] & tcp-rst != 0'` | Only from engine's fixed port to DE1 (expected, suppressed by pf) |

**Record for each test:** interface, scenario, duration, policy, observed traffic, verdict.

---

## Already verified (without packet capture)

| Test | Result | Method |
|------|--------|--------|
| Normal connection | PASS | curl via tunnel, exit IP 198.244.252.13 GB |
| IPv4 traffic | PASS | curl through tunnel successful |
| IPv6 blocked | PASS | curl -6 to IPv6 address: exit 35 (failed) |
| AAAA suppressed | PASS | dig AAAA example.com: empty |
| DNS routing | PASS | System resolver: 1.1.1.1, 8.8.8.8 (tunnel resolvers) |
| PF enabled | PASS | `/v1/state`: pf_enabled=true, anchor_loaded=true, anchor_wired=true |
| Engine healthy | PASS | Session state: healthy, RTT 133ms |

**Still needs packet capture (requires sudo tcpdump):** Tests 2-20, especially UDP/QUIC, WebRTC/STUN, crash scenarios, and exit switching.

## Status 2026-12-10

Blocked in the current session, not failed:

- this Mac has no passwordless `sudo`, so `tcpdump` cannot be started non-interactively;
- another VPN (`utun6`) holds the default route, so the helper deliberately refuses to connect;
- installing the matching 1.0.0 helper needs the interactive administrator prompt.

When those three are cleared, run the suite as written. Zero unauthorized outbound packets remains the pass criterion; nothing in this document is claimed as passed without a capture.
