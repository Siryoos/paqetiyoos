//go:build !windows

package profile

import (
	"errors"
	"net/netip"
)

func detectNative(netip.Addr, string) (Uplink, error) {
	return Uplink{}, errors.New("not available on this operating system")
}
