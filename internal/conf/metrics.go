package conf

import (
	"fmt"

	"paqet/internal/metrics"
)

// Metrics configures the optional Prometheus endpoint (disabled when Listen is empty).
type Metrics struct {
	Listen string `yaml:"listen"` // loopback only, e.g. 127.0.0.1:9100
	Pprof  bool   `yaml:"pprof"`  // also serve /debug/pprof on the same loopback listener
	// AllowNonLoopback explicitly permits binding the metrics endpoint to a
	// non-loopback address (e.g. a pod IP for a ServiceMonitor). Rejected by
	// security.strict; metrics carry no auth, so only enable behind isolation.
	AllowNonLoopback bool `yaml:"allow_non_loopback"`
}

func (m *Metrics) validate() []error {
	if m.Listen == "" {
		return nil
	}
	if m.Pprof && m.AllowNonLoopback {
		return []error{fmt.Errorf("metrics.pprof is not allowed with allow_non_loopback")}
	}
	if err := metrics.CheckListenAllow(m.Listen, m.AllowNonLoopback); err != nil {
		return []error{err}
	}
	return nil
}
