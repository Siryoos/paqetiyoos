package conf

import (
	"net"
)

type SOCKS5 struct {
	Listen_  string `yaml:"listen"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	// ExitOverride lets a local client pick the exit for ONE connection by
	// authenticating as user "exit" with the exit tag as password. Loopback
	// listeners only; no effect on other connections or the global exit.
	ExitOverride bool         `yaml:"exit_override"`
	Listen       *net.UDPAddr `yaml:"-"`
}

func (c *SOCKS5) setDefaults() {}
func (c *SOCKS5) validate() []error {
	var errors []error

	addr, err := validateAddr(c.Listen_, true)
	if err != nil {
		errors = append(errors, err)
	}
	c.Listen = addr
	return errors
}
