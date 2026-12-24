package client

import (
	"context"
	"fmt"
	"time"

	"paqet/internal/conf"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
	"paqet/internal/tnet/kcp"
)

var (
	authTimeout = 10 * time.Second
	tcpfTimeout = 10 * time.Second
)

// localError marks a failure to set the transport up on this host (interface,
// capture permissions). At startup it is a configuration error and fatal;
// everything that depends on the peer is retried instead.
type localError struct{ err error }

func (e *localError) Error() string { return e.err.Error() }
func (e *localError) Unwrap() error { return e.err }

type timedConn struct {
	cfg *conf.Conf
}

func (tc *timedConn) createConn(ctx context.Context) (tnet.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := kcp.Dial(tc.cfg.Server.Addr, tc.cfg.Transport.KCP, tc.cfg.Network)
	if err != nil {
		return nil, &localError{err}
	}
	return tc.setup(ctx, conn)
}

// setup sends the TCP flags and authenticates. It owns conn until it returns
// it: on error or cancellation conn has been closed when setup returns.
func (tc *timedConn) setup(ctx context.Context, conn tnet.Conn) (tnet.Conn, error) {
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { conn.Close(); close(closed) })
	err := tc.sendTCPF(conn)
	if err == nil {
		err = tc.sendAuth(conn)
	}
	if !stop() {
		<-closed
		return nil, ctx.Err()
	}
	if err != nil {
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
	_ = strm.SetDeadline(time.Now().Add(authTimeout))
	p := protocol.Proto{Type: protocol.PAUTH, AccountID: tc.cfg.Account.ID, Token: tc.cfg.Account.Token}
	if err := p.Write(strm); err != nil {
		return fmt.Errorf("account auth write: %w", err)
	}
	var r protocol.Proto
	if err := r.Read(strm); err != nil {
		return fmt.Errorf("account auth read: %w", err)
	}
	if r.Type != protocol.PACK {
		return fmt.Errorf("account auth: unexpected reply type %d", r.Type)
	}
	if r.Status != protocol.AckOK {
		return &RefusedError{Status: r.Status}
	}
	return nil
}

func (tc *timedConn) sendTCPF(conn tnet.Conn) error {
	strm, err := conn.OpenStrm()
	if err != nil {
		return err
	}
	defer strm.Close()
	_ = strm.SetWriteDeadline(time.Now().Add(tcpfTimeout))

	p := protocol.Proto{Type: protocol.PTCPF, TCPF: tc.cfg.Network.TCP.RF}
	return p.Write(strm)
}
