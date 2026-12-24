package kcp

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"paqet/internal/conf"
)

// handshakeTimeout bounds one TLS handshake on both roles. It allows for the
// backlog of a slow link, which can delay a new session by more than 10 s.
var handshakeTimeout = 30 * time.Second

// maxHandshakes bounds the TLS handshakes a listener runs at the same time.
// Connections over the limit are closed; the peer retries.
//
// A slot can be held for the full handshakeTimeout by a silent peer, and also by
// the leftover traffic of a session from before a server restart, so the limit
// leaves room for those.
const maxHandshakes = 1024

// handshakeRcvwnd is the receive window, in segments, until the handshake is
// done. It limits what a peer can make the server buffer before that to about
// 90 KB; a client's handshake messages fit easily.
const handshakeRcvwnd = 64

var statHandshakeFailures, statHandshakeRejected atomic.Int64

// newConn configures an established KCP session and puts smux on it, with a
// TLS 1.3 layer in between when cfg.TLS is set. It closes conn on failure.
func newConn(conn *kcp.UDPSession, cfg *conf.KCP, client bool) (*Conn, error) {
	aplConf(conn, cfg)
	var transport io.ReadWriteCloser = conn
	if cfg.TLS != nil {
		if !client {
			conn.SetWindowSize(cfg.Sndwnd, min(cfg.Rcvwnd, handshakeRcvwnd))
		}
		t, err := handshake(conn, cfg.TLS, client)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("kcp: TLS handshake failed: %w", err)
		}
		conn.SetWindowSize(cfg.Sndwnd, cfg.Rcvwnd)
		transport = t
	}
	newSession := smux.Server
	if client {
		newSession = smux.Client
	}
	sess, err := newSession(transport, smuxConf(cfg))
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("kcp: failed to create smux session: %w", err)
	}
	return &Conn{UDPSession: conn, Session: sess, stopAuto: autoStop(conn, cfg)}, nil
}

func handshake(conn *kcp.UDPSession, cfg *tls.Config, client bool) (io.ReadWriteCloser, error) {
	c := tls.Server(conn, cfg)
	if client {
		c = tls.Client(conn, cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return tlsConn{Conn: c, raw: conn}, nil
}

// tlsConn closes the KCP session without sending close_notify. KCP drops queued
// data on close, so the alert would not arrive, and waiting to send it could
// delay the teardown of a stalled session by seconds.
type tlsConn struct {
	*tls.Conn
	raw *kcp.UDPSession
}

func (c tlsConn) Close() error { return c.raw.Close() }
