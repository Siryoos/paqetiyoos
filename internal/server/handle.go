package server

import (
	"context"
	"errors"
	"io"
	"sync"

	"paqet/internal/accounts"
	"paqet/internal/flog"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

// connState carries authentication state for one transport connection. The
// session is bound by a PAUTH control stream before any proxy stream is
// accepted; all stream goroutines of the connection share the identity.
type connState struct {
	mu   sync.RWMutex
	sess *accounts.Session
	conn io.Closer
}

func (c *connState) session() *accounts.Session {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sess
}

func (c *connState) setSession(s *accounts.Session) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.sess = s
	c.mu.Unlock()
}

func (c *connState) closer() io.Closer {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.conn
}

func (s *Server) handleConn(ctx context.Context, conn tnet.Conn) {
	cs := &connState{conn: conn}
	defer func() {
		if sess := cs.session(); sess != nil {
			s.accountsMgr().Close(sess)
		}
	}()
	for {
		strm, err := conn.AcceptStrm()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			// A context-cancelled listener or peer close is normal during
			// shutdown/reconnect; keep it at debug level.
			flog.Debugf("failed to accept stream on %s: %v", conn.RemoteAddr(), err)
			return
		}
		statStreamsActive.Add(1)
		go func() {
			defer statStreamsActive.Add(-1)
			defer strm.Close()
			s.handleStrmState(ctx, strm, cs)
			flog.Debugf("stream %d from %s closed", strm.SID(), strm.RemoteAddr())
		}()
	}
}

// acquireStream takes one slot of the shared stream cap (egress.max_streams)
// for a legacy PTCP/PTCPA/PUDP stream. The exit path takes from the same
// counter in handleTCPX, so a client cannot multiply resource use by mixing
// protocol paths. max_streams <= 0 keeps the historical unlimited behaviour.
func (s *Server) acquireStream() (release func(), ok bool) {
	rel, err := s.admitStream(nil)
	if err != nil {
		return nil, false
	}
	return rel, true
}

// admitStream enforces authentication requirements, per-account limits and
// the global stream cap in one place for every proxy protocol path.
func (s *Server) admitStream(cs *connState) (func(), error) {
	mgr := s.accountsMgr()
	var sess *accounts.Session
	if cs != nil {
		sess = cs.session()
	}
	if mgr != nil && mgr.Enabled() && mgr.Require() && (sess == nil || !sess.Authenticated()) {
		if mgr != nil {
			mgr.Rejected.Add(1)
		}
		statEgressRejected.Add(1)
		return nil, accounts.ErrUnauthorized
	}
	var globalMax int64
	if s.cfg != nil {
		globalMax = int64(s.cfg.Egress.MaxStreams)
	}
	addGlobal := func() int64 { return streamsOpen.Add(1) }
	subGlobal := func() { streamsOpen.Add(-1) }
	rel, err := mgr.AcquireStream(sess, globalMax, addGlobal, subGlobal)
	if err != nil {
		statEgressRejected.Add(1)
		return nil, err
	}
	return rel, nil
}

// ackFor maps admission/authorization errors to a PACK status byte.
func ackFor(err error) byte {
	switch {
	case errors.Is(err, accounts.ErrUnauthorized):
		return protocol.AckUnauthorized
	case errors.Is(err, accounts.ErrDisabled):
		return protocol.AckDisabled
	case errors.Is(err, accounts.ErrExpired):
		return protocol.AckExpired
	case errors.Is(err, accounts.ErrExitDenied):
		return protocol.AckDenied
	default:
		return protocol.AckBusy
	}
}

func (s *Server) handleStrm(ctx context.Context, strm tnet.Strm) {
	s.handleStrmState(ctx, strm, &connState{})
}

func (s *Server) handleStrmState(ctx context.Context, strm tnet.Strm, cs *connState) {
	var p protocol.Proto
	err := p.Read(strm)
	if err != nil {
		statProtoErrors.Add(1)
		flog.Errorf("failed to read protocol message from stream %d: %v", strm.SID(), err)
		return
	}

	switch p.Type {
	case protocol.PAUTH:
		s.handleAuth(strm, &p, cs)
		return
	case protocol.PPING:
		s.handlePing(strm)
		return
	case protocol.PTCPF:
		s.handleTCPF(strm, &p)
		return
	}

	// PEXITS is a control query; require auth when configured.
	if p.Type == protocol.PEXITS {
		mgr := s.accountsMgr()
		sess := cs.session()
		if mgr != nil && mgr.Enabled() && mgr.Require() && (sess == nil || !sess.Authenticated()) {
			sendExitsEmpty(strm)
			return
		}
		s.handleExitsState(strm, sess)
		return
	}

	// Per-account bandwidth shaping wraps both directions of all proxy
	// streams after admission.
	wireStrm := strm
	if sess := cs.session(); sess != nil && sess.Authenticated() {
		wireStrm = &throttledStrm{Strm: strm, ctx: ctx, sess: sess}
	}

	switch p.Type {
	case protocol.PTCPX:
		statStreamsTCP.Add(1)
		s.handleTCPXState(ctx, wireStrm, &p, cs)
	case protocol.PTCP:
		rel, err := s.admitStream(cs)
		if err != nil {
			flog.Warnf("stream %d refused: %v", strm.SID(), err)
			return
		}
		defer rel()
		statStreamsTCP.Add(1)
		s.handleTCPProtocol(ctx, wireStrm, &p, false)
	case protocol.PTCPA:
		rel, err := s.admitStream(cs)
		if err != nil {
			flog.Warnf("stream %d refused: %v", strm.SID(), err)
			s.ack(strm, ackFor(err))
			return
		}
		defer rel()
		statStreamsTCP.Add(1)
		s.handleTCPProtocol(ctx, wireStrm, &p, true)
	case protocol.PUDP:
		rel, err := s.admitStream(cs)
		if err != nil {
			flog.Warnf("stream %d refused: %v", strm.SID(), err)
			return
		}
		defer rel()
		statStreamsUDP.Add(1)
		s.handleUDPProtocol(ctx, wireStrm, &p)
	default:
		statProtoErrors.Add(1)
		flog.Errorf("unknown protocol type %d on stream %d", p.Type, strm.SID())
	}
}

// throttledStrm applies the account's shared bandwidth bucket to both reads
// from and writes to the transport stream.
type throttledStrm struct {
	tnet.Strm
	ctx  context.Context
	sess *accounts.Session
}

func (t *throttledStrm) Read(p []byte) (int, error) {
	n, err := t.Strm.Read(p)
	if n > 0 {
		if werr := t.sess.WaitBytes(t.ctx, n); werr != nil {
			return 0, werr
		}
	}
	return n, err
}

func (t *throttledStrm) Write(p []byte) (int, error) {
	if len(p) > 0 {
		if werr := t.sess.WaitBytes(t.ctx, len(p)); werr != nil {
			return 0, werr
		}
	}
	return t.Strm.Write(p)
}
