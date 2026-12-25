package kcp

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"paqet/internal/conf"
)

// handshakeTimeout bounds one TLS handshake on both roles. It allows for the
// backlog of a slow link, which can delay a new session by more than 10 s.
var handshakeTimeout = 30 * time.Second

// firstByteTimeout is how long an accepted KCP session may exist without any
// in-order data. Real clients create a session by sending data. A session that
// stays empty is made of the remaining packets of an older one, typically from
// before a server restart; its first segments will never arrive.
var firstByteTimeout = 10 * time.Second

// maxHandshakes bounds the connections a listener sets up at the same time.
// Connections over the limit are closed; the peer retries. A silent peer can
// hold a slot for the full handshakeTimeout and a leftover session for
// firstByteTimeout, so the limit leaves room for those.
const maxHandshakes = 1024

// setupRcvwnd is the receive window, in segments, until an accepted connection
// is set up. It limits what an unknown peer can make the server buffer to about
// 45 KB. It also keeps the server from acknowledging the packets of a session
// from before its restart, so that the client notices the restart as silence.
const setupRcvwnd = 32

var statHandshakeFailures, statHandshakeRejected, statSilentClosed atomic.Int64

// newConn configures an established KCP session and puts smux on it, with a
// TLS 1.3 layer in between when cfg.TLS is set. It closes conn on failure.
func newConn(conn *kcp.UDPSession, cfg *conf.KCP, peers *peerActivity, client bool) (*Conn, error) {
	setup := *cfg
	if !client {
		setup.Rcvwnd = min(cfg.Rcvwnd, setupRcvwnd)
	}
	var limiter *sndLimiter
	if cfg.AdaptiveSndwnd {
		limiter = newSndLimiter(cfg.Sndwnd)
		setup.Sndwnd = limiter.wnd
	}
	aplConf(conn, &setup)
	heard, forget := peers.watch(conn.RemoteAddr(), max(silenceSuppress, 3*cfg.Smuxkalive/2))
	var guard *retransGuard
	var unguard func()
	if !cfg.AdaptiveSndwnd {
		guard = newRetransGuard(conn.GetSRTT, cfg.MTU, cfg.Sndwnd, cfg.Dshard, cfg.Pshard)
		key := peerKey(conn.RemoteAddr())
		peers.paces.Store(key, guard)
		unguard = func() { peers.paces.CompareAndDelete(key, guard) }
	}
	transport, err := establish(conn, cfg.TLS, client, guard)
	if err != nil {
		if unguard != nil {
			unguard()
		}
		forget()
		conn.Close()
		return nil, fmt.Errorf("kcp: %w", err)
	}
	if !client {
		heard.touch() // establish has received data, perhaps before the watch
		conn.SetWindowSize(0, cfg.Rcvwnd)
	}
	newSession := smux.Server
	if client {
		newSession = smux.Client
	}
	sess, err := newSession(transport, smuxConf(cfg))
	if err != nil {
		if unguard != nil {
			unguard()
		}
		forget()
		conn.Close()
		return nil, fmt.Errorf("kcp: failed to create smux session: %w", err)
	}
	done := make(chan struct{})
	c := &Conn{
		UDPSession: conn, Session: sess, stopAuto: autoStop(conn, cfg, limiter, guard),
		heard:         heard,
		takeoverAfter: max(takeoverSilence, 5*cfg.Smuxkalive),
		stopWatch: sync.OnceFunc(func() {
			close(done)
			forget()
			if unguard != nil {
				unguard()
			}
		}),
	}
	if limiter != nil {
		key := peerKey(conn.RemoteAddr())
		peers.sends.Store(key, limiter)
		go func() {
			limiter.run(conn, done)
			peers.sends.CompareAndDelete(key, limiter)
		}()
	}
	if client {
		c.PacketConn = peers.PacketConn
	}
	go closeWhenSilent(c, max(silenceTimeout, 6*cfg.Smuxkalive), done)
	return c, nil
}

// establish returns what smux runs on: the KCP session or TLS on top of it.
func establish(conn *kcp.UDPSession, cfg *tls.Config, client bool, guard *retransGuard) (io.ReadWriteCloser, error) {
	var raw kcpStream = conn
	if guard != nil {
		raw = &guardedStream{kcpStream: conn, guard: guard}
	}
	if !client {
		first := make([]byte, 1)
		conn.SetReadDeadline(time.Now().Add(firstByteTimeout))
		if _, err := io.ReadFull(conn, first); err != nil {
			return nil, fmt.Errorf("no data on a new session: %w", err)
		}
		conn.SetReadDeadline(time.Time{})
		raw = &prefixed{kcpStream: raw, prefix: first}
	}
	if cfg == nil {
		return raw, nil
	}
	t, err := handshake(raw, cfg, client)
	if err != nil {
		if !client {
			statHandshakeFailures.Add(1)
		}
		return nil, fmt.Errorf("TLS handshake failed: %w", err)
	}
	return t, nil
}

// kcpStream is the KCP session as seen by the layer above.
type kcpStream interface {
	net.Conn
	WriteBuffers(v [][]byte) (int, error) // used by smux
}

// guardedStream notifies retransGuard of bytes accepted by the KCP session.
type guardedStream struct {
	kcpStream
	guard *retransGuard
}

func (g *guardedStream) Write(b []byte) (int, error) {
	n, err := g.kcpStream.Write(b)
	g.guard.onWrite(n)
	return n, err
}

func (g *guardedStream) WriteBuffers(v [][]byte) (int, error) {
	n, err := g.kcpStream.WriteBuffers(v)
	g.guard.onWrite(n)
	return n, err
}

// prefixed returns prefix before the data of the session. It has one reader.
type prefixed struct {
	kcpStream
	prefix []byte
}

func (p *prefixed) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.kcpStream.Read(b)
}

func handshake(conn net.Conn, cfg *tls.Config, client bool) (io.ReadWriteCloser, error) {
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
	raw net.Conn
}

func (c tlsConn) Close() error { return c.raw.Close() }
