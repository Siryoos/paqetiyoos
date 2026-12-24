package server

import (
	"sync"
	"sync/atomic"

	"paqet/internal/metrics"
)

// Server-side counters exported through the Prometheus endpoint.
var (
	statSessionsActive atomic.Int64
	statSessionsTotal  atomic.Int64
	statStreamsActive  atomic.Int64
	statStreamsTCP     atomic.Int64
	statStreamsUDP     atomic.Int64
	statDialFailures   atomic.Int64
	statProtoErrors    atomic.Int64
	statEgressRejected atomic.Int64
	statUnauthRejected atomic.Int64
	statOnce           sync.Once
)

func registerStats() {
	statOnce.Do(func() {
		g := func(name, help string, a *atomic.Int64) metrics.Gauge {
			return metrics.Gauge{Name: name, Help: help, Value: func() float64 { return float64(a.Load()) }}
		}
		metrics.Register(
			g("paqet_server_sessions_active", "client sessions currently connected", &statSessionsActive),
			g("paqet_server_sessions_total", "client sessions accepted since start", &statSessionsTotal),
			g("paqet_server_streams_active", "proxied streams currently open", &statStreamsActive),
			g("paqet_server_tcp_streams_total", "TCP proxy streams accepted", &statStreamsTCP),
			g("paqet_server_udp_streams_total", "UDP proxy streams accepted", &statStreamsUDP),
			g("paqet_server_dial_failures_total", "outbound TCP dials that failed", &statDialFailures),
			g("paqet_server_egress_rejected_total", "streams refused by exit/egress policy", &statEgressRejected),
			g("paqet_server_unauthenticated_rejected_total", "connections closed because too many had not authenticated", &statUnauthRejected),
			g("paqet_server_exit_streams_total", "PTCPX streams dialled through an exit", &statStreamsExit),
			g("paqet_server_protocol_errors_total", "streams with unreadable or unknown protocol headers", &statProtoErrors),
		)
	})
}
