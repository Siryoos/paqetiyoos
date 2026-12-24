package server

import (
	"context"
	"errors"

	"paqet/internal/accounts"
	"paqet/internal/flog"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

func (s *Server) handleUDPProtocol(ctx context.Context, strm tnet.Strm, p *protocol.Proto, sess *accounts.Session) {
	addr := p.Addr.String()
	flog.Infof("accepted UDP stream %d: %s -> %s", strm.SID(), strm.RemoteAddr(), addr)
	conn, err := s.dialLegacy(ctx, "udp", addr)
	if err != nil {
		if errors.Is(err, errDeniedHost) {
			statEgressRejected.Add(1)
		}
		flog.Errorf("failed to establish UDP connection to %s for stream %d: %v", addr, strm.SID(), err)
		return
	}
	defer conn.Close()
	pipeUDP(ctx, strm, conn, sess, addr)
	flog.Debugf("closed UDP connection %s for stream %d", addr, strm.SID())
}
