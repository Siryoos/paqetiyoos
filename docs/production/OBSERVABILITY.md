# Observability

- Dashboard: `deploy/grafana/paqet-transport.json`
- Alerts: `deploy/prometheus/paqet-alerts.yml`; the chart ships the same file as
  a PrometheusRule (`prometheusRule.enabled`).
- Set `serviceMonitor.labels` and `prometheusRule.labels` to whatever your
  Prometheus selects on. Without the right label the objects are ignored
  silently. On a shared Prometheus, agree on alert routing before labelling the rules.

Metrics carry no account ids, addresses or tokens; the only custom labels are
the session number and the node API outcome. Neither the dashboard nor the rules may add such labels.

## Checks

```bash
promtool check rules deploy/prometheus/paqet-alerts.yml
promtool test rules deploy/prometheus/paqet-alerts_test.yml   # firing + quiet case each
python3 deploy/prometheus/check-metrics.py                    # only exported metrics
```

The rules and dashboard have not been loaded into a live Prometheus or Grafana.
CI does not run the last two commands yet.

The account state, quota, traffic and TLS handshake series exist only on
`dev/core`. Their alerts and panels are included and stay empty until that code
is merged and deployed.

## Runbook

Owner of every alert: `platform-transport`.

### PaqetTargetDown

Critical, after 3m. Paqet metrics endpoint on an instance cannot be scraped (process down or not started).

Check the pod or unit state and its last log lines. On Kubernetes the relay sidecar can be up while paqet is not, which gives this alert.

Clears when: the endpoint answers one scrape.

### PaqetMetricsAbsent

Critical, after 10m. No paqet process is reporting metrics at all.

Either every process is down or scraping is broken: check the ServiceMonitor labels against the Prometheus selector first.

Clears when: any paqet target is scraped again.

### PaqetRestartLoop

Warning, after 1m. Paqet on an instance restarted more than 3 times in 30m.

Read the previous container's log. Configuration errors and a missing NET_RAW exit immediately; exit code 137 means the memory limit.

Clears when: 3 or fewer restarts in the last 30m.

### PaqetServerNotReady

Critical, after 2m. Paqet server is not ready on an instance.

The process runs but does not accept sessions. During shutdown this is expected; otherwise restart it and keep the log.

Clears when: paqet_server_ready is 1.

### PaqetClientNotReady

Critical, after 2m. Paqet client has no usable transport session on an instance.

Check the server first. If the server address changed, restart the client: it resolves the name only once.

Clears when: paqet_client_ready is 1.

### PaqetSessionNotHealthy

Warning, after 5m. Paqet session N on an instance is not healthy.

One session is losing pings. Compare RTT and retransmits; a single slow session usually recovers alone.

Clears when: paqet_session_state is 0.

### PaqetAllSessionsFailed

Critical, after 2m. Every paqet session on an instance is recovering or failed (tunnel down).

The tunnel is down. Check server readiness, then the path: firewall, NOTRACK and RST rules, gateway MAC.

Clears when: one session is healthy or degraded.

### PaqetStreamsKilled

Warning, after 1m. Streams were cut by a session replacement on an instance.

User connections were cut. Look for the recovery log line at that time and the reason it gives.

Clears when: no stream cut in the last 15m.

### PaqetHighRetransmit

Warning, after 15m. KCP retransmit ratio above 15% on an instance (lossy path or window overshoot).

Lossy path or oversized windows. Lower `autownd_mbps` or `pace_mbps` before blaming the network.

Clears when: ratio at or below 15%.

### PaqetTxQueueDrops

Warning, after 10m. Packet TX drops or errors on an instance (kernel queue or NIC).

The kernel queue or NIC cannot keep up. Set `pace_mbps` just under the link rate.

Clears when: drops at or below 1/s and no errors for 5m.

### PaqetCpuHigh

Warning, after 10m. Paqet uses more than 1.6 cores on an instance (sized for 2 vCPU).

Compare with throughput: high CPU at low throughput points to retransmits or many tiny streams. The threshold assumes 2 vCPU.

Clears when: usage at or below 1.6 cores.

### PaqetMemoryHigh

Warning, after 10m. Paqet RSS above 1.2 GB on an instance.

Multiply `smuxbuf` by the session count. Reduce the buffers or the sessions per account.

Clears when: RSS at or below 1.2 GB.

### PaqetGoroutineLeak

Warning, after 2h. Goroutines grow steadily without matching stream load on an instance.

Capture a goroutine profile (pprof, not in strict mode) before restarting.

Clears when: growth stops.

### PaqetReplayAttempts

Warning, after 1m. Replayed sessions rejected on an instance (possible capture/replay attempt).

Someone may be replaying captured traffic. The sessions were rejected; note the time and source at the firewall.

Clears when: 3 or fewer rejections in the last hour.

### PaqetAccountAuthFailures

Warning, after 2m. Repeated account authentication failures on an instance.

A wrong or rotated token, or guessing. The metric has no account id by design; use the node log.

Clears when: 5 or fewer failures in the last 10m.

### PaqetAccountStreamsRejected

Warning, after 5m. Account limits or lifecycle rules are rejecting streams on an instance.

An account hit its stream limit, or is disabled or expired. Confirm with the platform before raising limits.

Clears when: 20 or fewer rejections in the last 10m.

### PaqetAccountBandwidthLimited

Info, after 5m. Account bandwidth shaping is delaying traffic on an instance.

Shaping works as configured. Informational; relevant only if a customer reports slowness.

Clears when: 100 or fewer delays in the last 15m.

### PaqetAccountStateFlushFailing

Critical, after 1m. Account state cannot be written on an instance (usage since the last write would be lost in a crash).

Check free space and permissions of `/var/lib/paqet`. Do not restart the process first: the unwritten counters exist only in memory.

Clears when: no failed write in the last 10m.

### PaqetTLSHandshakeFailures

Warning, after 5m. Repeated TLS handshake failures on an instance.

Usually clients with an outdated server pin after a key rotation, or clients without TLS. Compare the certificate's SPKI hash with the issued profiles.

Clears when: 20 or fewer failures in the last 10m.

### PaqetTLSHandshakesRejected

Warning, after 5m. Connections are refused on an instance because too many TLS handshakes are in progress.

A reconnect storm after a restart clears alone. If it lasts, someone holding the node's KCP key is flooding it.

Clears when: none refused in the last 10m.
