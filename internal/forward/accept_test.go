package forward

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type brokenListener struct{ calls atomic.Int32 }

func (l *brokenListener) Accept() (net.Conn, error) {
	l.calls.Add(1)
	return nil, errors.New("too many open files")
}
func (l *brokenListener) Close() error   { return nil }
func (l *brokenListener) Addr() net.Addr { return nil }

// A listener that keeps failing must not spin, and must still stop.
func TestFailingAcceptDoesNotSpin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	l := &brokenListener{}
	done := make(chan struct{})
	go func() { (&Forward{}).serveTCP(ctx, l); close(done) }()
	time.Sleep(3 * acceptRetry)
	if n := l.calls.Load(); n < 1 || n > 5 {
		t.Errorf("%d accept calls in %v", n, 3*acceptRetry)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop after cancel")
	}
}
