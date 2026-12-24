package client

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/tnet"
)

type fakeStrm struct{ net.Conn }

func (fakeStrm) SID() int     { return 1 }
func (fakeStrm) Close() error { return nil }

func (fakeStrm) Read([]byte) (int, error)         { return 0, io.EOF }
func (fakeStrm) Write(b []byte) (int, error)      { return len(b), nil }
func (fakeStrm) SetDeadline(time.Time) error      { return nil }
func (fakeStrm) SetWriteDeadline(time.Time) error { return nil }

type fakeConn struct {
	pingErr atomic.Value // error
	closed  atomic.Bool
	opens   atomic.Int32
}

func (f *fakeConn) OpenStrm() (tnet.Strm, error) {
	if f.closed.Load() {
		return nil, errors.New("closed")
	}
	f.opens.Add(1)
	return fakeStrm{}, nil
}
func (f *fakeConn) AcceptStrm() (tnet.Strm, error) { return nil, errors.New("n/a") }
func (f *fakeConn) Ping(bool) error {
	if e, _ := f.pingErr.Load().(error); e != nil {
		return e
	}
	return nil
}
func (f *fakeConn) Closed() bool                     { return f.closed.Load() }
func (f *fakeConn) Close() error                     { f.closed.Store(true); return nil }
func (f *fakeConn) LocalAddr() net.Addr              { return nil }
func (f *fakeConn) RemoteAddr() net.Addr             { return nil }
func (f *fakeConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeConn) SetWriteDeadline(time.Time) error { return nil }

func fastTimers(t *testing.T) {
	oh, od, ob, ow := healthInterval, degradedInterval, backoffMin, openWaitMax
	healthInterval, degradedInterval, backoffMin, openWaitMax = 20*time.Millisecond, 10*time.Millisecond, 10*time.Millisecond, 500*time.Millisecond
	t.Cleanup(func() { healthInterval, degradedInterval, backoffMin, openWaitMax = oh, od, ob, ow })
}

func TestPickPrefersLessLoaded(t *testing.T) {
	a, b := &slot{id: 1, conn: &fakeConn{}}, &slot{id: 2, conn: &fakeConn{}}
	p := &pool{slots: []*slot{a, b}}
	for i := 0; i < 20; i++ {
		st, err := p.open(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_ = st
	}
	if d := a.active.Load() - b.active.Load(); d > 1 || d < -1 {
		t.Fatalf("unbalanced: %d vs %d", a.active.Load(), b.active.Load())
	}
}

func TestFailedSessionIsReplacedAndRecovers(t *testing.T) {
	fastTimers(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := &fakeConn{}
	var dials atomic.Int32
	s := &slot{id: 1, ctx: ctx, conn: first, dial: func(context.Context) (tnet.Conn, error) {
		if dials.Add(1) < 3 { // two failed redials, then success
			return nil, errors.New("down")
		}
		return &fakeConn{}, nil
	}}
	hdone := make(chan struct{})
	go func() { s.health(); close(hdone) }()
	defer func() { cancel(); <-hdone; s.close() }()
	first.pingErr.Store(errors.New("no pong"))

	deadline := time.Now().Add(3 * time.Second)
	for s.Recoveries.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s.Recoveries.Load() != 1 || s.St() != StateHealthy {
		t.Fatalf("not recovered: rec=%d state=%v", s.Recoveries.Load(), s.St())
	}
	if !first.closed.Load() {
		t.Fatal("old session leaked (not closed)")
	}
	if dials.Load() != 3 {
		t.Fatalf("dials=%d want 3", dials.Load())
	}
}

// A failing ping must not tear down a session that still carries streams.
func TestBusySessionSurvivesPingTimeouts(t *testing.T) {
	fastTimers(t)
	ctx, cancel := context.WithCancel(context.Background())
	c := &fakeConn{}
	c.pingErr.Store(errors.New("slow"))
	s := &slot{id: 1, ctx: ctx, conn: c, dial: func(context.Context) (tnet.Conn, error) { return &fakeConn{}, nil }}
	s.active.Store(2)
	hdone := make(chan struct{})
	go func() { s.health(); close(hdone) }()
	time.Sleep(70 * time.Millisecond) // past failAfter, well under hardFailAfter
	cancel()
	<-hdone
	if c.closed.Load() || s.Recoveries.Load() != 0 {
		t.Fatal("busy session was replaced after only a few ping timeouts")
	}
	if s.St() != StateDegraded {
		t.Fatalf("state=%v want degraded", s.St())
	}
}

func TestOpenDoesNotSpinWhenAllDown(t *testing.T) {
	fastTimers(t)
	var dials atomic.Int32
	s := &slot{id: 1, dial: func(context.Context) (tnet.Conn, error) { dials.Add(1); return nil, errors.New("down") }}
	s.state.Store(int32(StateFailed))
	p := &pool{slots: []*slot{s}}
	start := time.Now()
	_, err := p.open(context.Background())
	if !errors.Is(err, ErrNoSession) {
		t.Fatalf("err=%v", err)
	}
	if el := time.Since(start); el < 400*time.Millisecond {
		t.Fatalf("returned too fast: %v", el)
	}
}

func TestConcurrentOpenClose(t *testing.T) {
	a := &slot{id: 1, conn: &fakeConn{}}
	p := &pool{slots: []*slot{a}}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := p.open(context.Background())
			if err == nil {
				st.Close()
				st.Close()
			}
		}()
	}
	wg.Wait()
	if a.active.Load() != 0 {
		t.Fatalf("active=%d, counter leak", a.active.Load())
	}
}

func TestBackoffBounded(t *testing.T) {
	for i := 0; i < 50; i++ {
		d := backoff(i)
		if d <= 0 || d > backoffMax {
			t.Fatalf("attempt %d: %v", i, d)
		}
	}
}
