package server

import (
	"context"
	"errors"
	"net"
	"time"

	"paqet/internal/accounts"
	"paqet/internal/flog"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

func (s *Server) handleTCPProtocol(ctx context.Context, strm tnet.Strm, p *protocol.Proto, sess *accounts.Session) {
	flog.Infof("accepted TCP stream %d: %s -> %s", strm.SID(), strm.RemoteAddr(), p.Addr.String())
	s.handleTCP(ctx, strm, p.Addr.String(), p.Type == protocol.PTCPA, sess)
}

func (s *Server) handleTCP(ctx context.Context, strm tnet.Strm, addr string, ack bool, sess *accounts.Session) {
	conn, err := s.dialLegacy(ctx, "tcp", addr)
	if errors.Is(err, errDeniedHost) {
		statEgressRejected.Add(1)
		if ack {
			s.ack(strm, protocol.AckDenied)
		}
		return
	}
	if err != nil {
		statDialFailures.Add(1)
		flog.Errorf("failed to establish TCP connection to %s for stream %d: %v", addr, strm.SID(), err)
		if ack {
			s.ack(strm, protocol.AckDialFailed)
		}
		return
	}
	defer conn.Close()
	if ack && s.ack(strm, protocol.AckOK) != nil {
		return
	}
	pipeTCP(ctx, strm, conn, sess, addr)
	flog.Debugf("closed TCP connection %s for stream %d", addr, strm.SID())
}

// errDeniedHost is errDenied for a destination refused as written, before any
// dial.
var errDeniedHost = errors.New("destination host denied by egress policy")

// dialLegacy dials for PTCP, PTCPA and PUDP streams, applying the opt-in egress
// policy: the written host is screened first and the resolved IP again.
func (s *Server) dialLegacy(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.cfg != nil && (s.cfg.Egress.DenyPrivate || len(s.cfg.Egress.Prefixes) > 0) {
		if h, _, err := net.SplitHostPort(addr); err == nil && s.deniedHost(h) {
			return nil, errDeniedHost
		}
		return s.dialDirectNet(ctx, network, addr)
	}
	d := &net.Dialer{Timeout: 8 * time.Second}
	return d.DialContext(ctx, network, addr)
}
