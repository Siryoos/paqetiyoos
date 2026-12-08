package conf

import "paqet/internal/metrics"

// Metrics configures the optional Prometheus endpoint (disabled when Listen is empty).
type Metrics struct {
	Listen string `yaml:"listen"` // loopback only, e.g. 127.0.0.1:9100
}

func (m *Metrics) validate() []error {
	if m.Listen == "" {
		return nil
	}
	if err := metrics.CheckListen(m.Listen); err != nil {
		return []error{err}
	}
	return nil
}
