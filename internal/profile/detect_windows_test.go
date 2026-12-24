package profile

import (
	"net"
	"net/netip"
	"testing"
)

// Runs against the real adapters of the machine.
func TestDetectOnThisMachine(t *testing.T) {
	u, err := NewDetector().Detect(netip.MustParseAddr("198.51.100.7"), "")
	if err != nil {
		t.Fatal(err)
	}
	if !guidRe.MatchString(u.GUID) {
		t.Errorf("unusable device name %q", u.GUID)
	}
	if usableMAC(u.RouterMAC.String()) == nil {
		t.Errorf("unusable gateway MAC")
	}
	ifc, err := net.InterfaceByName(u.Interface)
	if err != nil {
		t.Fatal(err)
	}
	as, _ := ifc.Addrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr() == u.Addr {
			return
		}
	}
	t.Errorf("the detected address is not on the detected interface")
}
