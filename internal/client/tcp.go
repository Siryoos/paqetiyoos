package client

import (
	"context"
	"fmt"
	"time"

	"paqet/internal/flog"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

const connectAckTimeout = 12 * time.Second

func (c *Client) TCP(ctx context.Context, addr string) (tnet.Strm, error) {
	return c.TCPVia(ctx, addr, "")
}

// TCPVia is TCP with an explicit exit tag for this one stream ("" = the
// client's current exit). Nothing global changes.
func (c *Client) TCPVia(ctx context.Context, addr, exit string) (tnet.Strm, error) {
	strm, err := c.newStrm(ctx)
	if err != nil {
		flog.Debugf("failed to create stream for TCP %s: %v", addr, err)
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { strm.Close() })
	defer stop()

	tAddr, err := tnet.NewAddr(addr)
	if err != nil {
		flog.Debugf("invalid TCP address %s: %v", addr, err)
		strm.Close()
		return nil, err
	}

	tag := exit
	if tag == "" {
		tag = c.Exit()
	}
	if tag != "" {
		return c.tcpExit(ctx, strm, tag, tAddr)
	}

	ack := c.cfg.Transport.ConnectAck
	typ := protocol.PTCP
	if ack {
		typ = protocol.PTCPA
	}
	p := protocol.Proto{Type: typ, Addr: tAddr}
	err = p.Write(strm)
	if err != nil {
		flog.Debugf("failed to write TCP protocol for %s on stream %d: %v", addr, strm.SID(), err)
		strm.Close()
		return nil, err
	}
	if ack {
		// server dials with an 8s timeout; allow for transport RTT on top
		strm.SetReadDeadline(time.Now().Add(connectAckTimeout))
		var a protocol.Proto
		if err := a.Read(strm); err != nil {
			strm.Close()
			return nil, fmt.Errorf("connect ack: %w", err)
		}
		if a.Type != protocol.PACK || a.Status != 0 {
			strm.Close()
			return nil, fmt.Errorf("remote dial to %s failed", addr)
		}
		strm.SetReadDeadline(time.Time{})
	}

	flog.Debugf("TCP stream %d created for %s", strm.SID(), addr)
	return strm, nil
}

// tcpExit opens a stream through a named server-side exit. The server always
// answers with a PACK, so a refused/denied/unreachable destination surfaces
// as an error here instead of a silent hang.
func (c *Client) tcpExit(ctx context.Context, strm tnet.Strm, tag string, a *tnet.Addr) (tnet.Strm, error) {
	p := protocol.Proto{Type: protocol.PTCPX, Tag: tag, Addr: a}
	if err := p.Write(strm); err != nil {
		strm.Close()
		c.ex.failed.Add(1)
		return nil, err
	}
	strm.SetReadDeadline(time.Now().Add(connectAckTimeout + 10*time.Second))
	var r protocol.Proto
	if err := r.Read(strm); err != nil {
		strm.Close()
		c.ex.failed.Add(1)
		return nil, fmt.Errorf("exit %s: connect ack: %w", tag, err)
	}
	if r.Type != protocol.PACK || r.Status != protocol.AckOK {
		strm.Close()
		c.ex.failed.Add(1)
		return nil, fmt.Errorf("exit %s: remote refused %s (status %d: %s)", tag, a, r.Status, ackText(r.Status))
	}
	strm.SetReadDeadline(time.Time{})
	es := &exitStrm{Strm: strm, c: c}
	c.ex.mu.Lock()
	c.ex.open[es] = struct{}{}
	c.ex.mu.Unlock()
	c.ex.opened.Add(1)
	return es, nil
}

func ackText(s byte) string {
	switch s {
	case protocol.AckDialFailed:
		return "dial failed"
	case protocol.AckUnknown:
		return "unknown exit"
	case protocol.AckDenied:
		return "destination denied"
	case protocol.AckBusy:
		return "stream limit"
	case protocol.AckUnauthorized:
		return "authentication required"
	case protocol.AckDisabled:
		return "account disabled"
	case protocol.AckExpired:
		return "account expired"
	case protocol.AckQuota:
		return "traffic quota exceeded"
	}
	return "error"
}
