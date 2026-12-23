package client

import (
	"fmt"
	"time"

	"paqet/internal/conf"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
	"paqet/internal/tnet/kcp"
)

type timedConn struct {
	cfg *conf.Conf
}

func (tc *timedConn) createConn() (tnet.Conn, error) {
	conn, err := kcp.Dial(tc.cfg.Server.Addr, tc.cfg.Transport.KCP, tc.cfg.Network)
	if err != nil {
		return nil, err
	}
	if err := tc.sendTCPF(conn); err != nil {
		conn.Close()
		return nil, err
	}
	if err := tc.sendAuth(conn); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// sendAuth authenticates this transport connection when an account is
// configured. It runs once per connection (including reconnects) before any
// proxy stream is opened, so credentials never race with user traffic. A
// legacy server rejects PAUTH; the client fails closed with a clear error.
func (tc *timedConn) sendAuth(conn tnet.Conn) error {
	if tc.cfg.Account.ID == "" {
		return nil
	}
	if len(tc.cfg.Account.Token) == 0 {
		return fmt.Errorf("account %q has no token", tc.cfg.Account.ID)
	}
	if len(tc.cfg.Account.Token) > 255 {
		return fmt.Errorf("account token exceeds 255 bytes")
	}
	strm, err := conn.OpenStrm()
	if err != nil {
		return err
	}
	defer strm.Close()
	_ = strm.SetDeadline(time.Now().Add(10 * time.Second))
	p := protocol.Proto{Type: protocol.PAUTH, AccountID: tc.cfg.Account.ID, Token: tc.cfg.Account.Token}
	if err := p.Write(strm); err != nil {
		return fmt.Errorf("account auth write: %w", err)
	}
	var r protocol.Proto
	if err := r.Read(strm); err != nil {
		return fmt.Errorf("account auth read: %w", err)
	}
	if r.Type != protocol.PACK || r.Status != protocol.AckOK {
		return fmt.Errorf("account %q authentication refused (status %d: %s)", tc.cfg.Account.ID, r.Status, ackText(r.Status))
	}
	_ = strm.SetDeadline(time.Time{})
	return nil
}

func (tc *timedConn) sendTCPF(conn tnet.Conn) error {
	strm, err := conn.OpenStrm()
	if err != nil {
		return err
	}
	defer strm.Close()

	p := protocol.Proto{Type: protocol.PTCPF, TCPF: tc.cfg.Network.TCP.RF}
	err = p.Write(strm)
	if err != nil {
		return err
	}
	return nil
}
