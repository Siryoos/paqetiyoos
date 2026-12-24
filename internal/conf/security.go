package conf

import (
	"fmt"
	"slices"
)

// Security enables the strict production profile. Strict mode enforces
// TLS, authenticated AEAD packet encryption, replay protection, secret keys supplied from
// a file, no pprof and loopback-only metrics. Defaults stay compatible with
// existing deployments until explicitly enabled.
type Security struct {
	Strict bool `yaml:"strict"`
}

var weakBlocks = []string{"aes", "aes-128", "aes-192", "salsa20", "blowfish", "twofish", "cast5", "3des", "tea", "xtea", "xor", "none", "null"}

func (c *Conf) validateSecurity() []error {
	if !c.Security.Strict {
		return nil
	}
	var errs []error
	k := c.Transport.KCP
	if k == nil {
		return nil
	}
	if !c.Transport.TLS.Enabled {
		errs = append(errs, fmt.Errorf("security.strict requires transport.tls.enabled"))
	}
	if slices.Contains(weakBlocks, k.Block_) {
		errs = append(errs, fmt.Errorf("security.strict requires an authenticated cipher (aes-128-gcm), got %q", k.Block_))
	}
	if k.KeyFile == "" {
		errs = append(errs, fmt.Errorf("security.strict requires kcp.key_file (inline keys are rejected)"))
	}
	if c.Role == "server" && !k.ReplayGuard {
		errs = append(errs, fmt.Errorf("security.strict requires kcp.replay_guard on the server"))
	}
	if c.Role == "server" && !c.Accounts.Enabled {
		errs = append(errs, fmt.Errorf("security.strict requires accounts.enabled on the server"))
	}
	if c.Role == "server" && !c.Accounts.Require {
		errs = append(errs, fmt.Errorf("security.strict requires accounts.require on the server"))
	}
	if c.Metrics.Pprof {
		errs = append(errs, fmt.Errorf("security.strict forbids metrics.pprof"))
	}
	if c.Metrics.AllowNonLoopback {
		errs = append(errs, fmt.Errorf("security.strict forbids non-loopback metrics"))
	}
	return errs
}
