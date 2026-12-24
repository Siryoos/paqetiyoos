package profile

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procSendARP = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("SendARP")

const (
	ifTypeEthernet = 6
	ifTypeWiFi     = 71
	ifOperUp       = 1
)

type winAdapter struct {
	name, guid string
	metric     uint32
	addrs      []netip.Prefix
	gateways   []netip.Addr
}

func winAdapters() ([]winAdapter, error) {
	const flags = windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(16 << 10)
	var buf []byte
	for {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) || size <= uint32(len(buf)) {
			return nil, fmt.Errorf("cannot list the network adapters: %w", err)
		}
	}
	var res []winAdapter
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		// Frames are written directly: only Ethernet-like links will do.
		if (a.IfType != ifTypeEthernet && a.IfType != ifTypeWiFi) || a.OperStatus != ifOperUp || a.PhysicalAddressLength != 6 {
			continue
		}
		w := winAdapter{name: windows.UTF16PtrToString(a.FriendlyName), guid: windows.BytePtrToString(a.AdapterName), metric: a.Ipv4Metric}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok && ip.Unmap().Is4() {
				w.addrs = append(w.addrs, netip.PrefixFrom(ip.Unmap(), int(u.OnLinkPrefixLength)))
			}
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if ip, ok := netip.AddrFromSlice(g.Address.IP()); ok && ip.Unmap().Is4() && !ip.IsUnspecified() {
				w.gateways = append(w.gateways, ip.Unmap())
			}
		}
		res = append(res, w)
	}
	return res, nil
}

func sendARP(ip netip.Addr) net.HardwareAddr {
	dst := ip.As4()
	mac, n := [8]byte{}, uint32(6)
	r, _, _ := procSendARP.Call(uintptr(*(*uint32)(unsafe.Pointer(&dst[0]))), 0, uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&n)))
	if r != 0 || n != 6 {
		return nil
	}
	return usableMAC(net.HardwareAddr(mac[:6]).String())
}

func detectNative(server netip.Addr, want string) (Uplink, error) {
	as, err := winAdapters()
	if err != nil {
		return Uplink{}, err
	}
	var best *winAdapter
	for i := range as {
		a := &as[i]
		if len(a.gateways) == 0 || len(a.addrs) == 0 || (want != "" && a.name != want) || (best != nil && a.metric >= best.metric) {
			continue
		}
		best = a
	}
	if best == nil {
		return Uplink{}, errors.New("no Ethernet or Wi-Fi adapter with an IPv4 default gateway (offline, or only a VPN?)")
	}
	hop, local := best.gateways[0], best.addrs[0]
	for _, p := range best.addrs {
		if p.Contains(hop) {
			local = p
			break
		}
	}
	if local.Contains(server) {
		hop = server
	}
	for i := 0; i < 3; i++ {
		if mac := sendARP(hop); mac != nil {
			return Uplink{Interface: best.name, GUID: `\Device\NPF_` + best.guid, Addr: local.Addr(), RouterMAC: mac}, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return Uplink{}, fmt.Errorf("cannot resolve the MAC address of the gateway on %q", best.name)
}
