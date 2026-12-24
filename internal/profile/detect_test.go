package profile

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

const procRoute = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
tun0	00000000	0100080A	0003	0	0	50	00000000	0	0	0
wlan0	00000000	0101A8C0	0003	0	0	600	00000000	0	0	0
eth0	00000000	0102A8C0	0003	0	0	100	00000000	0	0	0
wg0	00000000	00000000	0001	0	0	10	00000000	0	0	0
eth0	0002A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
`

const procARP = `IP address       HW type     Flags       HW address            Mask     Device
192.168.2.1      0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.2.1      0x1         0x2         aa:bb:cc:00:00:99     *        wlan0
192.168.2.1      0x1         0x2         52:54:00:12:34:56     *        eth0
192.168.2.50     0x1         0x2         52:54:00:00:00:50     *        eth0
`

const netstatNew = `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            link#22            UCSg                utun4
default            10.8.0.1           UGScg               utun5
default            192.168.2.1        UGScIg                en0
127                127.0.0.1          UCS                   lo0
`

const netstatOld = `Internet:
Destination        Gateway            Flags        Refs      Use   Netif Expire
default            192.168.2.1        UGSc          101        0     en0
`

var gw = netip.MustParseAddr("192.168.2.1")

func TestParseProcRoute(t *testing.T) {
	r := parseProcRoute(procRoute, binary.LittleEndian)
	if len(r) != 3 || r[2] != (route{"eth0", gw, 100}) || r[1].gateway.String() != "192.168.1.1" {
		t.Fatalf("%+v", r)
	}
	be := parseProcRoute("eth0 00000000 C0A80201 0003 0 0 100 00000000 0 0 0", binary.BigEndian)
	if len(be) != 1 || be[0].gateway != gw {
		t.Fatalf("big endian: %+v", be)
	}
	if r := parseProcRoute("garbage\neth0 00000000 zz 0003 0 0 x 00000000", binary.LittleEndian); len(r) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestParseProcARP(t *testing.T) {
	if m := parseProcARP(procARP, "eth0", gw); m.String() != "52:54:00:12:34:56" {
		t.Fatalf("%v", m)
	}
	if m := parseProcARP(strings.Split(procARP, "\n")[1], "eth0", gw); m != nil {
		t.Fatalf("incomplete entry used: %v", m)
	}
}

func TestParseNetstat(t *testing.T) {
	r := parseNetstat(netstatNew)
	if len(r) != 2 || r[1].iface != "en0" || r[1].gateway != gw {
		t.Fatalf("%+v", r)
	}
	if r := parseNetstat(netstatOld); len(r) != 1 || r[0].iface != "en0" {
		t.Fatalf("old column layout: %+v", r)
	}
}

func TestParseARP(t *testing.T) {
	out := "? (192.168.2.10) at 1:2:3:4:5:6 on en0 ifscope [ethernet]\n? (192.168.2.1) at 0:1a:2b:3:4:5 on en0 ifscope [ethernet]\n"
	if m := parseARP(out, gw); m.String() != "00:1a:2b:03:04:05" {
		t.Fatalf("%v", m)
	}
	if m := parseARP("? (192.168.2.1) at (incomplete) on en0 ifscope [ethernet]\n", gw); m != nil {
		t.Fatalf("%v", m)
	}
}

func TestUsableMAC(t *testing.T) {
	for _, s := range []string{"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:zz", "aa:bb:cc:dd:ee:123"} {
		if m := usableMAC(s); m != nil {
			t.Errorf("%q accepted as %v", s, m)
		}
	}
	if usableMAC("AA-BB-CC-DD-EE-0F") == nil {
		t.Error("Windows notation rejected")
	}
}

func fakeDetector(goos string) *Detector {
	eth := func(cidr ...string) iface {
		i := iface{mac: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
		for _, c := range cidr {
			i.addrs = append(i.addrs, netip.MustParsePrefix(c))
		}
		return i
	}
	ifs := map[string]iface{
		"tun0":  {addrs: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24")}},
		"utun5": {addrs: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24")}},
		"eth0":  eth("fe80::1/64", "169.254.3.3/16", "10.9.9.9/24", "192.168.2.20/24"),
		"en0":   eth("192.168.2.20/24"),
		"wlan0": eth("192.168.1.20/24"),
	}
	return &Detector{
		GOOS: goos,
		ReadFile: func(p string) ([]byte, error) {
			return []byte(map[string]string{"/proc/net/route": procRoute, "/proc/net/arp": procARP}[p]), nil
		},
		Run: func(name string, _ ...string) (string, error) {
			if strings.HasSuffix(name, "netstat") {
				return netstatNew, nil
			}
			return "? (192.168.2.1) at 52:54:0:12:34:56 on en0 ifscope [ethernet]\n", nil
		},
		Iface: func(n string) (iface, error) {
			if i, ok := ifs[n]; ok {
				return i, nil
			}
			return iface{}, errors.New("not found")
		},
		Nudge: func(netip.Addr) {},
	}
}

func TestDetect(t *testing.T) {
	remote := netip.MustParseAddr("198.51.100.7")
	for goos, want := range map[string]string{"linux": "eth0", "darwin": "en0"} {
		d := fakeDetector(goos)
		if goos == "linux" && binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
			continue // the fixture is little endian
		}
		u, err := d.Detect(remote, "")
		if err != nil || u.Interface != want || u.Addr.String() != "192.168.2.20" || u.RouterMAC.String() != "52:54:00:12:34:56" {
			t.Fatalf("%s: %+v %v", goos, u, err)
		}
	}
	d := fakeDetector("linux")
	if u, err := d.Detect(netip.MustParseAddr("192.168.2.50"), ""); err != nil || u.RouterMAC.String() != "52:54:00:00:00:50" {
		t.Fatalf("server on the local segment: %+v %v", u, err)
	}
	if _, err := d.Detect(remote, "wlan0"); err == nil || !strings.Contains(err.Error(), "--gateway-mac") {
		t.Fatalf("unresolved gateway: %v", err)
	}
	if _, err := d.Detect(remote, "tun0"); err == nil {
		t.Fatal("tunnel accepted")
	}
	if _, err := d.Detect(netip.MustParseAddr("2001:db8::1"), ""); err == nil {
		t.Fatal("IPv6 must ask for explicit values")
	}
	w := fakeDetector("windows")
	if _, err := w.Detect(remote, ""); err == nil {
		t.Fatal("detected without a way to ask the system")
	}
	w.Native = func(s netip.Addr, want string) (Uplink, error) { return Uplink{Interface: want, Addr: s}, nil }
	if u, err := w.Detect(remote, "Ethernet 2"); err != nil || u.Interface != "Ethernet 2" || u.Addr != remote {
		t.Fatalf("%+v %v", u, err)
	}
}

func TestManual(t *testing.T) {
	v4, guid := netip.MustParseAddr("198.51.100.7"), `\Device\NPF_{01234567-89AB-CDEF-0123-456789ABCDEF}`
	for _, tc := range []struct {
		name, goos, addr, mac, guid string
		ok                          bool
	}{
		{"linux", "linux", "192.0.2.1", "02:00:00:00:00:01", "", true},
		{"windows", "windows", "192.0.2.1", "02-00-00-00-00-01", guid, true},
		{"windows bad guid", "windows", "192.0.2.1", "02-00-00-00-00-01", "{x}", false},
		{"guid elsewhere", "linux", "192.0.2.1", "02:00:00:00:00:01", guid, false},
		{"family", "linux", "2001:db8::1", "02:00:00:00:00:01", "", false},
		{"address", "linux", "x", "02:00:00:00:00:01", "", false},
		{"mac", "linux", "192.0.2.1", "ff:ff:ff:ff:ff:ff", "", false},
	} {
		if _, err := Manual(tc.goos, v4, "eth0", tc.addr, tc.mac, tc.guid); (err == nil) != tc.ok {
			t.Errorf("%s: err=%v", tc.name, err)
		}
	}
}

func TestResolveServerPrefersIPv4(t *testing.T) {
	d := &Detector{Lookup: func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("198.51.100.7")}, nil
	}}
	if ip, err := d.ResolveServer("node.example.com:443"); err != nil || !ip.Is4() {
		t.Fatalf("%v %v", ip, err)
	}
}
