package socket

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/metrics"
)

// TX queue pressure counters (exported via metrics).
var (
	TxRetried   atomic.Int64 // sends that hit a full TX queue and succeeded after a short wait
	TxDropped   atomic.Int64 // sends dropped after retries; KCP retransmits them like any lost packet
	TxErrors    atomic.Int64 // non-transient send errors (returned to the caller)
	metricsOnce sync.Once
)

func registerTxMetrics() {
	metricsOnce.Do(func() {
		metrics.Register(
			metrics.Gauge{Name: "paqet_tx_queue_full_retried_total", Help: "sends retried after a full kernel TX queue", Value: func() float64 { return float64(TxRetried.Load()) }},
			metrics.Gauge{Name: "paqet_tx_queue_full_dropped_total", Help: "packets dropped after a full TX queue persisted", Value: func() float64 { return float64(TxDropped.Load()) }},
			metrics.Gauge{Name: "paqet_tx_errors_total", Help: "non-transient packet send errors", Value: func() float64 { return float64(TxErrors.Load()) }},
		)
	})
}

// isTxQueueFull reports whether err is the transient "kernel TX queue is full"
// condition (ENOBUFS / EAGAIN / ENOMEM from pcap_sendpacket). gopacket returns
// these as plain strings, so match on the libc messages.
func isTxQueueFull(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "No buffer space available") ||
		strings.Contains(s, "Resource temporarily unavailable") ||
		strings.Contains(s, "Cannot allocate memory")
}

var txBackoff = []time.Duration{100 * time.Microsecond, 400 * time.Microsecond, 1600 * time.Microsecond}

// writeBackpressure runs send; a full TX queue is treated as congestion loss,
// not a fatal socket error: back off briefly (bounded, ~2 ms total) and, if the
// queue is still full, drop the packet and report success so the transport
// above (KCP) retransmits instead of tearing the session down.
func writeBackpressure(send func() error) error {
	err := send()
	if err == nil || !isTxQueueFull(err) {
		if err != nil {
			TxErrors.Add(1)
		}
		return err
	}
	for _, d := range txBackoff {
		time.Sleep(d)
		if err = send(); err == nil {
			TxRetried.Add(1)
			return nil
		}
		if !isTxQueueFull(err) {
			TxErrors.Add(1)
			return err
		}
	}
	TxDropped.Add(1)
	return nil
}
