package server

import (
	"context"

	"paqet/internal/flog"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

func (s *Server) handleConn(ctx context.Context, conn tnet.Conn) {
	for {
		strm, err := conn.AcceptStrm()
		if err != nil {
			flog.Errorf("failed to accept stream on %s: %v", conn.RemoteAddr(), err)
			return
		}
		statStreamsActive.Add(1)
		go func() {
			defer statStreamsActive.Add(-1)
			defer strm.Close()
			s.handleStrm(ctx, strm)
			flog.Debugf("stream %d from %s closed", strm.SID(), strm.RemoteAddr())
		}()
	}
}

// acquireStream takes one slot of the shared stream cap (egress.max_streams)
// for a legacy PTCP/PTCPA/PUDP stream. The exit path takes from the same
// counter in handleTCPX, so a client cannot multiply resource use by mixing
// protocol paths. max_streams <= 0 keeps the historical unlimited behaviour.
func (s *Server) acquireStream() (release func(), ok bool) {
	if s.cfg == nil || s.cfg.Egress.MaxStreams <= 0 {
		return func() {}, true
	}
	max := int64(s.cfg.Egress.MaxStreams)
	if streamsOpen.Add(1) > max {
		streamsOpen.Add(-1)
		statEgressRejected.Add(1)
		return nil, false
	}
	return func() { streamsOpen.Add(-1) }, true
}

func (s *Server) handleStrm(ctx context.Context, strm tnet.Strm) {
	var p protocol.Proto
	err := p.Read(strm)
	if err != nil {
		statProtoErrors.Add(1)
		flog.Errorf("failed to read protocol message from stream %d: %v", strm.SID(), err)
		return
	}

	switch p.Type {
	case protocol.PPING:
		s.handlePing(strm)
	case protocol.PTCPF:
		s.handleTCPF(strm, &p)
	case protocol.PTCPX:
		statStreamsTCP.Add(1)
		s.handleTCPX(ctx, strm, &p) // takes its own slot and answers PACK
	case protocol.PEXITS:
		s.handleExits(strm)
	case protocol.PTCP:
		rel, ok := s.acquireStream()
		if !ok {
			flog.Warnf("stream %d refused: stream cap reached", strm.SID())
			return
		}
		defer rel()
		statStreamsTCP.Add(1)
		s.handleTCPProtocol(ctx, strm, &p, false)
	case protocol.PTCPA:
		rel, ok := s.acquireStream()
		if !ok {
			flog.Warnf("stream %d refused: stream cap reached", strm.SID())
			s.ack(strm, protocol.AckBusy)
			return
		}
		defer rel()
		statStreamsTCP.Add(1)
		s.handleTCPProtocol(ctx, strm, &p, true)
	case protocol.PUDP:
		rel, ok := s.acquireStream()
		if !ok {
			flog.Warnf("stream %d refused: stream cap reached", strm.SID())
			return
		}
		defer rel()
		statStreamsUDP.Add(1)
		s.handleUDPProtocol(ctx, strm, &p)
	default:
		statProtoErrors.Add(1)
		flog.Errorf("unknown protocol type %d on stream %d", p.Type, strm.SID())
	}
}
