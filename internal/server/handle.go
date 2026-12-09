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
		s.handleTCPX(ctx, strm, &p)
	case protocol.PEXITS:
		s.handleExits(strm)
	case protocol.PTCP:
		statStreamsTCP.Add(1)
		s.handleTCPProtocol(ctx, strm, &p, false)
	case protocol.PTCPA:
		statStreamsTCP.Add(1)
		s.handleTCPProtocol(ctx, strm, &p, true)
	case protocol.PUDP:
		statStreamsUDP.Add(1)
		s.handleUDPProtocol(ctx, strm, &p)
	default:
		statProtoErrors.Add(1)
		flog.Errorf("unknown protocol type %d on stream %d", p.Type, strm.SID())
	}
}
