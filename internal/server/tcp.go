package server

import (
	"context"
	"net"
	"sync"
	"time"

	"paqet/internal/flog"
	"paqet/internal/pkg/buffer"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

func (s *Server) handleTCPProtocol(ctx context.Context, strm tnet.Strm, p *protocol.Proto, ack bool) {
	flog.Infof("accepted TCP stream %d: %s -> %s", strm.SID(), strm.RemoteAddr(), p.Addr.String())
	s.handleTCP(ctx, strm, p.Addr.String(), ack)
}

func (s *Server) handleTCP(ctx context.Context, strm tnet.Strm, addr string, ack bool) {
	var conn net.Conn
	var err error
	if s.cfg != nil && (s.cfg.Egress.DenyPrivate || len(s.cfg.Egress.Prefixes) > 0) {
		// opt-in egress policy also covers legacy PTCP/PTCPA streams
		if h, _, e := net.SplitHostPort(addr); e == nil && s.deniedHost(h) {
			statEgressRejected.Add(1)
			if ack {
				s.ack(strm, protocol.AckDenied)
			}
			return
		}
		conn, err = s.dialDirect(ctx, addr)
	} else {
		dialer := &net.Dialer{Timeout: 8 * time.Second}
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		statDialFailures.Add(1)
		flog.Errorf("failed to establish TCP connection to %s for stream %d: %v", addr, strm.SID(), err)
		if ack {
			a := protocol.Proto{Type: protocol.PACK, Status: 1}
			a.Write(strm)
		}
		return
	}
	if ack {
		a := protocol.Proto{Type: protocol.PACK}
		if err := a.Write(strm); err != nil {
			conn.Close()
			return
		}
	}
	defer func() {
		conn.Close()
		flog.Debugf("closed TCP connection %s for stream %d", addr, strm.SID())
	}()

	errChan := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); err := buffer.CopyT(conn, strm); buffer.CloseWrite(conn); errChan <- err }() // client -> target
	go func() { defer wg.Done(); err := buffer.CopyT(strm, conn); buffer.CloseWrite(strm); errChan <- err }() // target -> client

	// Drain both directions before teardown. smux has no half-close, so after
	// the first direction ends the other gets a bounded grace period instead of
	// being truncated immediately.
	select {
	case err := <-errChan:
		if err != nil {
			flog.Errorf("TCP stream %d failed for %s -> %s: %v", strm.SID(), conn.RemoteAddr(), addr, err)
		}
	case <-ctx.Done():
	}
	grace := time.NewTimer(30 * time.Second)
	select {
	case err := <-errChan:
		if err != nil {
			flog.Errorf("TCP stream %d failed for %s -> %s: %v", strm.SID(), conn.RemoteAddr(), addr, err)
		}
	case <-ctx.Done():
	case <-grace.C:
		flog.Debugf("TCP stream %d half-close grace elapsed; tearing down", strm.SID())
	}
	grace.Stop()
	conn.Close()
	strm.Close()
	wg.Wait()
}
