package conf

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
)

// Exit is a server-side egress path. The client only ever names a tag; the
// upstream address never travels over the wire, so a client cannot make the
// server dial an arbitrary local service.
type Exit struct {
	Tag     string   `yaml:"tag"`
	Label   string   `yaml:"label"`
	Country string   `yaml:"country"` // expected ISO-3166 alpha-2, informational and verified by the verifier
	Kind    string   `yaml:"kind"`    // "direct" or "socks5"
	Socks   string   `yaml:"socks"`   // loopback host:port for kind socks5
	Members []string `yaml:"members"` // kind auto: ordered fallback list of other exit tags
}

// Egress restricts what the server may dial on behalf of a client.
type Egress struct {
	DenyPrivate bool           `yaml:"deny_private"`
	DenyCIDRs   []string       `yaml:"deny_cidrs"`
	MaxStreams  int            `yaml:"max_streams"` // 0 = unlimited
	Prefixes    []netip.Prefix `yaml:"-"`
}

// Control is the local client control socket (unix, mode 0600).
type Control struct {
	Socket string `yaml:"socket"`
	UID    int    `yaml:"uid"` // owner of the socket; -1/0 = leave as the process user
	GID    int    `yaml:"gid"`
}

var tagRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)

func (c *Conf) validateExits() []error {
	var errs []error
	seen := map[string]bool{}
	for i, e := range c.Exits {
		if !tagRe.MatchString(e.Tag) {
			errs = append(errs, fmt.Errorf("exits[%d] bad tag %q", i, e.Tag))
		}
		if seen[e.Tag] {
			errs = append(errs, fmt.Errorf("exits[%d] duplicate tag %q", i, e.Tag))
		}
		seen[e.Tag] = true
		switch e.Kind {
		case "direct":
			if e.Socks != "" {
				errs = append(errs, fmt.Errorf("exits[%d] direct exit must not set socks", i))
			}
		case "socks5":
			h, _, err := net.SplitHostPort(e.Socks)
			ip := net.ParseIP(h)
			if err != nil || ip == nil || !ip.IsLoopback() {
				errs = append(errs, fmt.Errorf("exits[%d] socks must be a loopback ip:port, got %q", i, e.Socks))
			}
		case "auto":
			if len(e.Members) == 0 {
				errs = append(errs, fmt.Errorf("exits[%d] auto exit needs members", i))
			}
		default:
			errs = append(errs, fmt.Errorf("exits[%d] kind must be direct, socks5 or auto", i))
		}
	}
	for i, e := range c.Exits {
		if e.Kind != "auto" {
			continue
		}
		for _, m := range e.Members {
			ok := false
			for _, o := range c.Exits {
				if o.Tag == m && o.Kind != "auto" {
					ok = true
				}
			}
			if !ok {
				errs = append(errs, fmt.Errorf("exits[%d] member %q is not a non-auto exit", i, m))
			}
		}
	}
	for _, s := range c.Egress.DenyCIDRs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("egress.deny_cidrs %q: %v", s, err))
			continue
		}
		c.Egress.Prefixes = append(c.Egress.Prefixes, p)
	}
	if c.Egress.MaxStreams < 0 {
		errs = append(errs, fmt.Errorf("egress.max_streams must be >= 0"))
	}
	if c.Exit != "" && c.Role == "client" && !tagRe.MatchString(c.Exit) {
		errs = append(errs, fmt.Errorf("exit %q is not a valid tag", c.Exit))
	}
	return errs
}
