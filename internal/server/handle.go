package server

import (
	"context"
	"errors"
	"time"

	"paqet/internal/accounts"
	"paqet/internal/flog"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

// handleStrm reads the protocol header of a stream and serves it.
//
// Before authentication only control messages are answered. PTCPF is one of
// them by design: clients send it before PAUTH because the reply may need
// those TCP flags to get through, and it only affects packets to the sender.
func (s *Server) handleStrm(ctx context.Context, strm tnet.Strm, cs *connState) {
	var p protocol.Proto
	strm.SetReadDeadline(time.Now().Add(headerTimeout))
	if err := p.Read(strm); err != nil {
		statProtoErrors.Add(1)
		flog.Errorf("failed to read protocol message from stream %d: %v", strm.SID(), err)
		return
	}
	strm.SetReadDeadline(time.Time{})

	switch p.Type {
	case protocol.PAUTH:
		s.handleAuth(strm, &p, cs)
	case protocol.PCLOSE:
		if cs.signOff(s.accountsMgr()) {
			s.ack(strm, protocol.AckOK)
		}
	case protocol.PPING:
		s.handlePing(strm)
	case protocol.PTCPF:
		s.handleTCPF(strm, &p)
	case protocol.PEXITS:
		s.handleExits(strm, cs.session())
	case protocol.PACCT:
		s.handleAccount(strm, cs.session())
	case protocol.PTCP, protocol.PTCPA, protocol.PTCPX, protocol.PUDP:
		s.handleProxy(ctx, strm, &p, cs)
	default:
		statProtoErrors.Add(1)
		flog.Errorf("unknown protocol type %d on stream %d", p.Type, strm.SID())
	}
}

// handleProxy admits and serves a proxy stream of any type.
func (s *Server) handleProxy(ctx context.Context, strm tnet.Strm, p *protocol.Proto, cs *connState) {
	release, err := s.admit(cs, p)
	if err != nil {
		statEgressRejected.Add(1)
		flog.Warnf("stream %d refused: %v", strm.SID(), err)
		if p.Type == protocol.PTCPA || p.Type == protocol.PTCPX {
			s.ack(strm, ackFor(err))
		}
		return
	}
	defer release()

	sess := cs.session()
	switch p.Type {
	case protocol.PTCPX:
		statStreamsTCP.Add(1)
		s.handleTCPX(ctx, strm, p, sess)
	case protocol.PTCP, protocol.PTCPA:
		statStreamsTCP.Add(1)
		s.handleTCPProtocol(ctx, strm, p, sess)
	case protocol.PUDP:
		statStreamsUDP.Add(1)
		s.handleUDPProtocol(ctx, strm, p, sess)
	}
}

// admit is the single place that decides whether a proxy stream may start:
// authentication, exit authorization, drain state, account limits and the
// server-wide egress.max_streams cap (0 = unlimited).
func (s *Server) admit(cs *connState, p *protocol.Proto) (release func(), err error) {
	mgr, sess := s.accountsMgr(), cs.session()
	if sess == nil && mgr.Require() {
		mgr.Rejected.Add(1)
		return nil, accounts.ErrUnauthorized
	}
	if !s.exitAllowed(sess, p) {
		mgr.Rejected.Add(1)
		return nil, accounts.ErrExitDenied
	}
	if !cs.beginStream() {
		return nil, errDraining
	}
	releaseAccount, err := mgr.AcquireStream(sess)
	if err != nil {
		cs.endStream()
		return nil, err
	}
	release = func() {
		s.streamsOpen.Add(-1)
		releaseAccount()
		cs.endStream()
	}
	limit := 0
	if s.cfg != nil {
		limit = s.cfg.Egress.MaxStreams
	}
	if n := s.streamsOpen.Add(1); limit > 0 && n > int64(limit) {
		release()
		return nil, accounts.ErrStreamLimit
	}
	return release, nil
}

// exitAllowed applies the account's allowed_exits. PTCPX names its exit. The
// older PTCP, PTCPA and PUDP streams always leave through this host's own
// network, so a restricted account may use them only if its list contains an
// exit of kind "direct"; an "auto" group with a direct member is not enough.
func (s *Server) exitAllowed(sess *accounts.Session, p *protocol.Proto) bool {
	if !sess.Restricted() {
		return true
	}
	if p.Type == protocol.PTCPX {
		return sess.ExitAllowed(p.Tag)
	}
	for _, e := range s.cfg.Exits {
		if e.Kind == "direct" && sess.ExitAllowed(e.Tag) {
			return true
		}
	}
	return false
}

func (s *Server) ack(strm tnet.Strm, status byte) error {
	a := protocol.Proto{Type: protocol.PACK, Status: status}
	return a.Write(strm)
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
	case errors.Is(err, accounts.ErrQuota):
		return protocol.AckQuota
	case errors.Is(err, accounts.ErrExitDenied), errors.Is(err, errIdentityBound):
		return protocol.AckDenied
	default:
		return protocol.AckBusy
	}
}
