package server

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/accounts"
	"paqet/internal/flog"
	"paqet/internal/tnet"
)

// Limits on peers that hold the shared KCP key but have not authenticated.
// They apply only when accounts.require is set.
const (
	maxUnauthConns   = 1024 // server-wide
	maxUnauthStreams = 16   // concurrent streams per connection
)

var (
	// authTimeout is how long a connection may exist without an account. It
	// starts after the TLS handshake, which has its own deadline, and must stay
	// above the 30 s that clients allow themselves for PAUTH.
	authTimeout = 45 * time.Second
	// headerTimeout bounds the wait for a stream's protocol header.
	headerTimeout = 30 * time.Second
	// drainLinger is the time between the end of the last stream and closing a
	// connection while draining. KCP discards unsent data on close, so closing
	// at once could cut off the end of a response.
	drainLinger = 2 * time.Second
)

var (
	errIdentityBound = errors.New("connection is bound to another account")
	errDraining      = errors.New("server is shutting down")
)

// connState is the state shared by all streams of one transport connection:
// the account bound by PAUTH and the number of open proxy streams.
type connState struct {
	conn   io.Closer
	onAuth func() // called when an account is bound; may be nil

	mu        sync.Mutex
	sess      *accounts.Session
	closed    bool // no account may be bound any more
	draining  bool // no proxy stream may start any more
	open      int  // proxy streams
	idleSince time.Time
}

func (c *connState) session() *accounts.Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sess
}

// bind authenticates the connection. The lock is held throughout, so of
// several concurrent PAUTH streams exactly one decides the identity, and a
// session is never created for a connection that has already ended.
func (c *connState) bind(mgr *accounts.Manager, id, token string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.closed:
		return accounts.ErrUnauthorized
	case c.sess != nil && c.sess.AccountID() != id:
		return errIdentityBound
	case c.sess != nil:
		return mgr.Verify(id, token)
	}
	sess, err := mgr.Authenticate(id, token, c.conn)
	if err != nil {
		return err
	}
	c.sess = sess
	if c.onAuth != nil {
		c.onAuth()
	}
	return nil
}

// release ends the account session once the connection is finished.
func (c *connState) release(mgr *accounts.Manager) {
	c.mu.Lock()
	c.closed = true
	sess := c.sess
	c.mu.Unlock()
	mgr.Release(sess)
}

// signOff frees the account's session slot and refuses new proxy streams. The
// connection stays open for drainLinger so that the answer can be delivered.
// It does nothing on a connection without an account.
func (c *connState) signOff(mgr *accounts.Manager) bool {
	if c.session() == nil {
		return false
	}
	c.release(mgr)
	c.mu.Lock()
	c.draining = true
	c.mu.Unlock()
	time.AfterFunc(drainLinger, func() { c.conn.Close() })
	return true
}

// expireUnauthenticated closes the connection if no account has been bound.
func (c *connState) expireUnauthenticated() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess == nil {
		c.closed = true
		c.conn.Close()
	}
}

// beginStream registers a proxy stream; it fails while draining.
func (c *connState) beginStream() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.draining {
		return false
	}
	c.open++
	return true
}

func (c *connState) endStream() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.open--
	c.idleSince = time.Now()
	if c.draining && c.open == 0 {
		c.closeIdle()
	}
}

// drain refuses new proxy streams and closes the connection as soon as the
// open ones have finished.
func (c *connState) drain() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.draining {
		return
	}
	c.draining = true
	if c.open == 0 {
		c.closeIdle()
	}
}

func (c *connState) closeIdle() {
	time.AfterFunc(max(0, drainLinger-time.Since(c.idleSince)), func() { c.conn.Close() })
}

// handleConn serves the streams of one connection. It returns after the
// connection is closed and all its streams have ended.
func (s *Server) handleConn(ctx context.Context, conn tnet.Conn, cs *connState) {
	mgr := s.accountsMgr()
	ctx, cancel := context.WithCancel(ctx)
	var streams sync.WaitGroup
	defer func() {
		conn.Close()
		cancel()
		streams.Wait()
		cs.release(mgr)
	}()

	if mgr.Require() {
		if s.unauthConns.Add(1) > maxUnauthConns {
			s.unauthConns.Add(-1)
			statUnauthRejected.Add(1)
			return
		}
		timer := time.AfterFunc(authTimeout, cs.expireUnauthenticated)
		cs.onAuth = sync.OnceFunc(func() {
			timer.Stop()
			s.unauthConns.Add(-1)
		})
		defer cs.onAuth()
	}

	var running atomic.Int64
	for {
		strm, err := conn.AcceptStrm()
		if err != nil {
			// Normal when the peer disconnects or the server shuts down.
			flog.Debugf("failed to accept stream on %s: %v", conn.RemoteAddr(), err)
			return
		}
		if mgr.Require() && running.Load() >= maxUnauthStreams && cs.session() == nil {
			strm.Close()
			continue
		}
		running.Add(1)
		statStreamsActive.Add(1)
		streams.Go(func() {
			defer running.Add(-1)
			defer statStreamsActive.Add(-1)
			defer strm.Close()
			s.handleStrm(ctx, strm, cs)
			flog.Debugf("stream %d from %s closed", strm.SID(), strm.RemoteAddr())
		})
	}
}
