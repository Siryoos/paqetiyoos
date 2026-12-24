package diag

import (
	"errors"

	"github.com/gopacket/gopacket/pcap"
)

// PacketLibrary reports a missing packet capture library.
func PacketLibrary() error {
	if err := pcap.LoadWinPCAP(); err != nil {
		return errors.New("Npcap is not installed (https://npcap.com)")
	}
	return nil
}
