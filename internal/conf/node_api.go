package conf

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const minNodeTokenLen = 32

// NodeAPI configures the server's control API (docs/production/NODE-API.md).
// It manages runtime accounts and therefore needs accounts.state_dir.
type NodeAPI struct {
	Listen    string `yaml:"listen"` // "ip:port" or "unix:/path"; empty = off
	CertFile  string `yaml:"cert_file"`
	KeyFile   string `yaml:"key_file"`
	TokenFile string `yaml:"token_file"`

	Token string `yaml:"-"`
}

// UnixPath returns the socket path of a "unix:" listener, or "".
func (n *NodeAPI) UnixPath() string {
	p, ok := strings.CutPrefix(n.Listen, "unix:")
	if !ok {
		return ""
	}
	return p
}

func (c *Conf) validateNodeAPI() []error {
	n := &c.NodeAPI
	if n.Listen == "" {
		return nil
	}
	var errs []error
	if c.Role != "server" {
		errs = append(errs, fmt.Errorf("node_api is only valid on the server"))
	}
	if c.Accounts.StateDir == "" {
		errs = append(errs, fmt.Errorf("node_api requires accounts.state_dir"))
	}
	if (n.CertFile == "") != (n.KeyFile == "") {
		errs = append(errs, fmt.Errorf("node_api requires both cert_file and key_file"))
	}
	if strings.HasPrefix(n.Listen, "unix:") {
		if !filepath.IsAbs(n.UnixPath()) {
			errs = append(errs, fmt.Errorf("node_api.listen unix socket path must be absolute"))
		}
	} else {
		host, _, err := net.SplitHostPort(n.Listen)
		if err != nil {
			errs = append(errs, fmt.Errorf("node_api.listen invalid: %v", err))
		} else if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && n.CertFile == "" {
			errs = append(errs, fmt.Errorf("node_api on a non-loopback address requires cert_file and key_file"))
		}
		if n.TokenFile == "" {
			errs = append(errs, fmt.Errorf("node_api on TCP requires token_file"))
		}
	}
	if n.TokenFile != "" {
		b, err := os.ReadFile(n.TokenFile)
		if err != nil {
			errs = append(errs, fmt.Errorf("node_api.token_file unreadable: %v", err))
		} else if n.Token = strings.TrimSpace(string(b)); len(n.Token) < minNodeTokenLen {
			errs = append(errs, fmt.Errorf("node_api.token_file must contain at least %d bytes", minNodeTokenLen))
		}
	}
	return errs
}
