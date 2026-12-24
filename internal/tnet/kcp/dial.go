package kcp

import (
	"fmt"
	"net"

	"github.com/xtaci/kcp-go/v5"

	"paqet/internal/conf"
	"paqet/internal/socket"
	"paqet/internal/tnet"
)

func Dial(addr *net.UDPAddr, cfg *conf.KCP, netCfg conf.Network) (tnet.Conn, error) {
	nCfg := netCfg
	packetConn, err := socket.New(&nCfg)
	if err != nil {
		return nil, fmt.Errorf("kcp: failed to create packetconn: %w", err)
	}
	return DialOn(addr, cfg, packetConn)
}

// DialOn is Dial over an existing packet conn, which the returned Conn owns.
// With cfg.TLS set it returns only after the TLS handshake has succeeded.
func DialOn(addr *net.UDPAddr, cfg *conf.KCP, packetConn net.PacketConn) (tnet.Conn, error) {
	peers := &peerActivity{PacketConn: packetConn}
	conn, err := kcp.NewConn(addr.String(), cfg.Block, cfg.Dshard, cfg.Pshard, peers)
	if err != nil {
		packetConn.Close()
		return nil, fmt.Errorf("kcp: failed to dial connection: %w", err)
	}
	c, err := newConn(conn, cfg, peers, true)
	if err != nil {
		packetConn.Close()
		return nil, err
	}
	return c, nil
}
