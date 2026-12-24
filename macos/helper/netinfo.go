package main

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
)

var run = func(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

func isIP(s string) bool   { _, err := netip.ParseAddr(s); return err == nil }
func isCIDR(s string) bool { _, err := netip.ParsePrefix(s); return err == nil }

func splitHostPortIP(s string) (netip.Addr, string, error) {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return netip.Addr{}, "", err
	}
	a, err := netip.ParseAddr(h)
	if err != nil {
		return a, "", fmt.Errorf("server host must be an IP address (no DNS before the tunnel is up): %v", err)
	}
	return a, p, nil
}

// NetInfo is the physical uplink the raw-TCP engine must bind to.
type NetInfo struct {
	Iface     string   `json:"iface"`
	IP        string   `json:"ip"`
	Gateway   string   `json:"gateway"`
	RouterMAC string   `json:"router_mac"`
	Physical  []string `json:"physical_ifaces"`
	OtherVPN  string   `json:"other_vpn,omitempty"` // interface that currently carries internet traffic and is not ours
}

var macRe = regexp.MustCompile(`at ([0-9a-fA-F]{1,2}(:[0-9a-fA-F]{1,2}){5})`)

// normMAC pads macOS arp output (e.g. "0:1a:2b:3:4:5").
func normMAC(m string) string {
	parts := strings.Split(m, ":")
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	return strings.ToLower(strings.Join(parts, ":"))
}

// parseDefaults extracts (gateway, iface) pairs of IPv4 default routes from `netstat -rn -f inet`.
func parseDefaults(out string) (res [][2]string) {
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) >= 4 && f[0] == "default" && isIP(f[1]) {
			res = append(res, [2]string{f[1], f[3]})
		}
	}
	return
}

func parseInetAddr(out string) string {
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) >= 2 && f[0] == "inet" {
			return f[1]
		}
	}
	return ""
}

func parseRouteIface(out string) string {
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) == 2 && f[0] == "interface:" {
			return f[1]
		}
	}
	return ""
}

func detectNet() (NetInfo, error) {
	var ni NetInfo
	out, err := run("/usr/sbin/netstat", "-rn", "-f", "inet")
	if err != nil {
		return ni, fmt.Errorf("netstat: %v", err)
	}
	for _, d := range parseDefaults(out) {
		if strings.HasPrefix(d[1], "en") || strings.HasPrefix(d[1], "bridge") {
			ni.Gateway, ni.Iface = d[0], d[1]
			break
		}
	}
	if ni.Iface == "" {
		return ni, fmt.Errorf("no physical default route (en*): offline?")
	}
	ifc, _ := run("/sbin/ifconfig", ni.Iface)
	ni.IP = parseInetAddr(ifc)
	if ni.IP == "" {
		return ni, fmt.Errorf("interface %s has no IPv4 address", ni.Iface)
	}
	run("/sbin/ping", "-c", "1", "-t", "1", ni.Gateway) // populate ARP
	arp, _ := run("/usr/sbin/arp", "-n", ni.Gateway)
	if m := macRe.FindStringSubmatch(arp); m != nil {
		ni.RouterMAC = normMAC(m[1])
	} else {
		return ni, fmt.Errorf("cannot resolve router MAC for %s", ni.Gateway)
	}
	all, _ := run("/sbin/ifconfig", "-l")
	for _, n := range strings.Fields(all) {
		if strings.HasPrefix(n, "en") || strings.HasPrefix(n, "bridge") {
			ni.Physical = append(ni.Physical, n)
		}
	}
	return ni, nil
}

// otherVPN reports the non-physical interface carrying a public internet
// destination right now (ignoring our own TUN). Used before connecting so we
// never fight an already-running VPN for the default route.
func otherVPN() string {
	out, err := run("/sbin/route", "-n", "get", "1.1.1.1")
	if err != nil {
		return ""
	}
	i := parseRouteIface(out)
	if strings.HasPrefix(i, "utun") && i != tunName {
		return i
	}
	return ""
}

func sameNet(a, b NetInfo) bool {
	return a.Iface == b.Iface && a.IP == b.IP && a.Gateway == b.Gateway && a.RouterMAC == b.RouterMAC
}

func sprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }
