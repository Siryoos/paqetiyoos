package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"paqet/internal/conf"
	"paqet/internal/protocol"
	"paqet/internal/socket"
	"paqet/internal/tnet"
	"paqet/internal/tnet/kcp"
)

// authTimeout covers a reconnect to a server that is still sending the backlog
// of the previous session: on a 1 Mbit/s bottleneck one KCP window queues for
// about 11 s, retransmissions extend that, and the PACK waits behind it.
var (
	authTimeout = 30 * time.Second
	tcpfTimeout = 10 * time.Second
	byeTimeout  = 500 * time.Millisecond // shutdown must never feel stuck
)

// localError marks a failure to set the transport up on this host (interface,
// capture permissions). At startup it is a configuration error and fatal;
// everything that depends on the peer is retried instead.
type localError struct{ err error }

func (e *localError) Error() string { return e.err.Error() }
func (e *localError) Unwrap() error { return e.err }

type timedConn struct {
	cfg    *conf.Conf
	uplink *uplink // nil = the configured network
}

func (tc *timedConn) createConn(ctx context.Context) (tnet.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	nCfg := tc.cfg.Network
	if tc.uplink != nil {
		if err := tc.uplink.apply(&nCfg); err != nil { // offline: retried, not a configuration error
			return nil, fmt.Errorf("no usable network: %w", err)
		}
	}
	pc, err := socket.New(&nCfg)
	if err != nil {
		return nil, &localError{fmt.Errorf("failed to open the raw socket: %w", err)}
	}
	return tc.dialOn(ctx, pc)
}

// dialOn establishes and authenticates a session over pc, which it owns.
func (tc *timedConn) dialOn(ctx context.Context, pc net.PacketConn) (tnet.Conn, error) {
	// DialOn may block in the TLS handshake; closing pc is what ends it early.
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { pc.Close(); close(closed) })
	conn, err := kcp.DialOn(tc.cfg.Server.Addr, tc.cfg.Transport.KCP, pc)
	if !stop() {
		<-closed
		if err == nil {
			conn.Close()
		}
		return nil, ctx.Err()
	}
	if errors.Is(err, conf.ErrPinMismatch) {
		return nil, &RefusedError{ServerKey: true}
	}
	if err != nil {
		return nil, err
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

// sendBye signs an authenticated connection off, so that the server frees the
// account's session slot at once instead of after a keepalive timeout. It is
// best effort. Closing a KCP session drops what is still queued, so conn stays
// open until the server reacts (PACK, or end of stream from an older server) or
// byeTimeout has passed; that wait is what gets the message onto the wire.
func (tc *timedConn) sendBye(conn tnet.Conn) {
	if conn.Closed() {
		return
	}
	done := make(chan struct{})
	go func() { // OpenStrm has no deadline; the caller's conn.Close ends it
		defer close(done)
		strm, err := conn.OpenStrm()
		if err != nil {
			return
		}
		_ = strm.SetDeadline(time.Now().Add(byeTimeout))
		if (&protocol.Proto{Type: protocol.PCLOSE}).Write(strm) == nil {
			var r protocol.Proto
			_ = r.Read(strm)
		}
	}()
	t := time.NewTimer(byeTimeout)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	}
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
