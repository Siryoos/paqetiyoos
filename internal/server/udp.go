package server

import (
	"context"
	"net"
	"time"

	"paqet/internal/flog"
	"paqet/internal/pkg/buffer"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

func (s *Server) handleUDPProtocol(ctx context.Context, strm tnet.Strm, p *protocol.Proto) {
	flog.Infof("accepted UDP stream %d: %s -> %s", strm.SID(), strm.RemoteAddr(), p.Addr.String())
	s.handleUDP(ctx, strm, p.Addr.String())
}

func (s *Server) handleUDP(ctx context.Context, strm tnet.Strm, addr string) {
	var conn net.Conn
	var err error
	if s.cfg != nil && (s.cfg.Egress.DenyPrivate || len(s.cfg.Egress.Prefixes) > 0) {
		// same policy as TCP: screen the written host, re-check the resolved IP
		if h, _, e := net.SplitHostPort(addr); e == nil && s.deniedHost(h) {
			statEgressRejected.Add(1)
			flog.Warnf("UDP stream %d: destination %s denied", strm.SID(), addr)
			return
		}
		conn, err = s.dialDirectNet(ctx, "udp", addr)
	} else {
		dialer := &net.Dialer{Timeout: 8 * time.Second}
		conn, err = dialer.DialContext(ctx, "udp", addr)
	}
	if err != nil {
		flog.Errorf("failed to establish UDP connection to %s for stream %d: %v", addr, strm.SID(), err)
		return
	}
	defer func() {
		conn.Close()
		flog.Debugf("closed UDP connection %s for stream %d", addr, strm.SID())
	}()

	errChan := make(chan error, 2)
	go func() { errChan <- buffer.CopyU(conn, strm) }()
	go func() { errChan <- buffer.CopyU(strm, conn) }()

	select {
	case err := <-errChan:
		if err != nil {
			flog.Errorf("UDP stream %d failed for %s -> %s: %v", strm.SID(), conn.RemoteAddr(), addr, err)
		}
	case <-ctx.Done():
	}
}
