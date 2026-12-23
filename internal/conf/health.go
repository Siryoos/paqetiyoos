package conf

import "fmt"
import "net"

// Health configures the optional plain HTTP probe listener (/livez, /readyz).
// It exposes no metrics or diagnostics and may bind a pod IP for Kubernetes probes.
type Health struct {
	Listen string `yaml:"listen"`
}

func (h *Health) validate() []error {
	if h.Listen == "" {
		return nil
	}
	if _, _, err := net.SplitHostPort(h.Listen); err != nil {
		return []error{fmt.Errorf("health.listen invalid: %v", err)}
	}
	return nil
}

func (c *Conf) validateHealth() []error { return c.Health.validate() }
