package profile

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Uplink is what the raw socket needs to know about the local network.
type Uplink struct {
	Interface string
	GUID      string // Windows only: \Device\NPF_{...}
	Addr      netip.Addr
	RouterMAC net.HardwareAddr
}

type iface struct {
	mac   net.HardwareAddr
	addrs []netip.Prefix
}

// Detector finds the uplink toward a server. Its functions are replaced in
// tests; the parsers it uses are platform independent.
type Detector struct {
	GOOS     string
	ReadFile func(string) ([]byte, error)
	Run      func(name string, args ...string) (string, error)
	Iface    func(name string) (iface, error)
	Lookup   func(host string) ([]netip.Addr, error)
	Nudge    func(netip.Addr)                                     // makes the kernel resolve a neighbour
	Wait     time.Duration                                        // between neighbour table reads
	Native   func(server netip.Addr, want string) (Uplink, error) // Windows: asks the system itself
}

func NewDetector() *Detector {
	return &Detector{
		GOOS:     runtime.GOOS,
		ReadFile: os.ReadFile,
		Run: func(name string, args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, name, args...).Output()
			return string(out), err
		},
		Iface: systemIface,
		Lookup: func(host string) ([]netip.Addr, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		Nudge: func(a netip.Addr) {
			if c, err := net.Dial("udp", netip.AddrPortFrom(a, 9).String()); err == nil {
				c.Write([]byte{0})
				c.Close()
			}
		},
		Wait:   200 * time.Millisecond,
		Native: detectNative,
	}
}

func systemIface(name string) (iface, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return iface{}, fmt.Errorf("interface %q not found", name)
	}
	if i.Flags&net.FlagUp == 0 {
		return iface{}, fmt.Errorf("interface %q is down", name)
	}
	as, err := i.Addrs()
	if err != nil {
		return iface{}, err
	}
	r := iface{mac: i.HardwareAddr}
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			r.addrs = append(r.addrs, p)
		}
	}
	return r, nil
}

// ResolveServer resolves the server the way the client will: IPv4 is preferred.
func (d *Detector) ResolveServer(addr string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.Addr{}, errors.New("invalid server address")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	ips, err := d.Lookup(host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, errors.New("the server host name does not resolve")
	}
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return ip.Unmap(), nil
		}
	}
	return ips[0], nil
}

type route struct {
	iface   string
	gateway netip.Addr
	metric  uint64
}

// Detect finds interface, local address and gateway MAC for server. want
// restricts the search to one interface.
func (d *Detector) Detect(server netip.Addr, want string) (Uplink, error) {
	if !server.Is4() {
		return Uplink{}, errors.New("the server is reached over IPv6, which is not detected automatically: pass --interface, --address and --gateway-mac")
	}
	var routes []route
	switch d.GOOS {
	case "windows":
		if d.Native == nil {
			return Uplink{}, errors.New("automatic network detection is not available")
		}
		return d.Native(server, want)
	case "linux":
		b, err := d.ReadFile("/proc/net/route")
		if err != nil {
			return Uplink{}, fmt.Errorf("cannot read the routing table: %w", err)
		}
		routes = parseProcRoute(string(b), binary.NativeEndian)
	case "darwin":
		out, err := d.Run("/usr/sbin/netstat", "-rn", "-f", "inet")
		if err != nil {
			return Uplink{}, fmt.Errorf("cannot read the routing table: %w", err)
		}
		routes = parseNetstat(out)
	default:
		return Uplink{}, fmt.Errorf("automatic network detection is not available on %s", d.GOOS)
	}

	// Frames are written to the wire directly, so only an Ethernet-like
	// interface with a gateway will do. A VPN tunnel has no hardware address.
	var best *route
	var link iface
	for i := range routes {
		r := &routes[i]
		if (want != "" && r.iface != want) || (best != nil && r.metric >= best.metric) {
			continue
		}
		l, err := d.Iface(r.iface)
		if err != nil || len(l.mac) != 6 {
			continue
		}
		best, link = r, l
	}
	if best == nil {
		if want != "" {
			return Uplink{}, fmt.Errorf("interface %q has no usable IPv4 default route with a gateway", want)
		}
		return Uplink{}, errors.New("no Ethernet or Wi-Fi interface with an IPv4 default gateway (offline, or only a VPN or PPP link?): pass --interface")
	}

	var local netip.Prefix
	for _, p := range link.addrs {
		if !p.Addr().Is4() || p.Addr().IsLinkLocalUnicast() {
			continue
		}
		if !local.IsValid() || (p.Contains(best.gateway) && !local.Contains(best.gateway)) {
			local = p
		}
	}
	if !local.IsValid() {
		return Uplink{}, fmt.Errorf("interface %q has no IPv4 address", best.iface)
	}
	hop := best.gateway
	if local.Contains(server) {
		hop = server // same network segment: no router in between
	}
	mac, err := d.neighbour(best.iface, hop)
	if err != nil {
		return Uplink{}, err
	}
	return Uplink{Interface: best.iface, Addr: local.Addr(), RouterMAC: mac}, nil
}

func (d *Detector) neighbour(ifname string, ip netip.Addr) (net.HardwareAddr, error) {
	for i := 0; ; i++ {
		var mac net.HardwareAddr
		if d.GOOS == "linux" {
			if b, err := d.ReadFile("/proc/net/arp"); err == nil {
				mac = parseProcARP(string(b), ifname, ip)
			}
		} else {
			out, _ := d.Run("/usr/sbin/arp", "-n", ip.String())
			mac = parseARP(out, ip)
		}
		if mac != nil {
			return mac, nil
		}
		if i == 10 {
			return nil, fmt.Errorf("cannot resolve the MAC address of the gateway %s on %s: pass --gateway-mac", ip, ifname)
		}
		d.Nudge(ip)
		time.Sleep(d.Wait)
	}
}

// parseProcRoute returns the default routes with a gateway in /proc/net/route.
// The kernel prints each address as one integer in host byte order.
func parseProcRoute(s string, order binary.ByteOrder) (res []route) {
	const up, gw = 0x1, 0x2
	for _, ln := range strings.Split(s, "\n") {
		f := strings.Fields(ln)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err1 := strconv.ParseUint(f[3], 16, 32)
		g, err2 := strconv.ParseUint(f[2], 16, 32)
		metric, err3 := strconv.ParseUint(f[6], 10, 32)
		if err1 != nil || err2 != nil || err3 != nil || flags&(up|gw) != up|gw {
			continue
		}
		var b [4]byte
		order.PutUint32(b[:], uint32(g))
		res = append(res, route{f[0], netip.AddrFrom4(b), metric})
	}
	return res
}

// parseProcARP looks ip up in /proc/net/arp, skipping incomplete entries.
func parseProcARP(s, ifname string, ip netip.Addr) net.HardwareAddr {
	for _, ln := range strings.Split(s, "\n") {
		f := strings.Fields(ln)
		if len(f) != 6 || f[0] != ip.String() || f[5] != ifname {
			continue
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if err != nil || flags&0x2 == 0 { // ATF_COM
			continue
		}
		if m := usableMAC(f[3]); m != nil {
			return m
		}
	}
	return nil
}

// parseNetstat returns the IPv4 default routes with a gateway address from
// `netstat -rn -f inet` on macOS, in table order. The column of the interface
// differs between releases, so it is taken from the header.
func parseNetstat(s string) (res []route) {
	col := 3
	for _, ln := range strings.Split(s, "\n") {
		f := strings.Fields(ln)
		if len(f) > 0 && f[0] == "Destination" {
			for i, h := range f {
				if h == "Netif" {
					col = i
				}
			}
			continue
		}
		if len(f) <= col || f[0] != "default" {
			continue
		}
		gw, err := netip.ParseAddr(f[1])
		if err != nil || !gw.Is4() {
			continue // link#N: a point-to-point or scoped route
		}
		res = append(res, route{f[col], gw, uint64(len(res))})
	}
	return res
}

var arpRe = regexp.MustCompile(`\(([0-9.]+)\) at ([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5}) `)

// parseARP reads `arp -n <ip>` on macOS, which drops leading zeros.
func parseARP(s string, ip netip.Addr) net.HardwareAddr {
	for _, m := range arpRe.FindAllStringSubmatch(s, -1) {
		if m[1] == ip.String() {
			return usableMAC(m[2])
		}
	}
	return nil
}

// usableMAC parses a unicast Ethernet address, allowing one-digit octets.
func usableMAC(s string) net.HardwareAddr {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '-' })
	if len(parts) != 6 {
		return nil
	}
	mac := make(net.HardwareAddr, 6)
	zero := true
	for i, p := range parts {
		if len(p) == 1 {
			p = "0" + p
		}
		b, err := hex.DecodeString(p)
		if err != nil || len(b) != 1 {
			return nil
		}
		mac[i] = b[0]
		zero = zero && b[0] == 0
	}
	if zero || mac[0]&1 == 1 {
		return nil
	}
	return mac
}

var guidRe = regexp.MustCompile(`^\\Device\\NPF_\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$`)

// Manual builds an uplink from values given by the user. It is the way in where
// detection is not available: IPv6 and unusual networks.
func Manual(goos string, server netip.Addr, ifname, addr, mac, guid string) (Uplink, error) {
	u := Uplink{Interface: ifname, GUID: guid, RouterMAC: usableMAC(mac)}
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Unmap().IsGlobalUnicast() || a.Zone() != "" {
		return u, errors.New("--address must be the unicast IP address of the interface")
	}
	u.Addr = a.Unmap()
	if u.Addr.Is4() != server.Is4() {
		return u, errors.New("--address and the server address must be of the same IP family")
	}
	if u.RouterMAC == nil {
		return u, errors.New("--gateway-mac must be a unicast MAC address")
	}
	if goos == "windows" && !guidRe.MatchString(guid) {
		return u, errors.New(`--guid must look like \Device\NPF_{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`)
	}
	if goos != "windows" && guid != "" {
		return u, errors.New("--guid is only used on Windows")
	}
	return u, nil
}
