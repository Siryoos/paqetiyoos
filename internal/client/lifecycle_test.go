package client

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"paqet/internal/conf"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

// sessConn is a transport connection over a real smux session.
type sessConn struct {
	smuxConn
	closes atomic.Int32
}

func (c *sessConn) Close() error { c.closes.Add(1); return c.cli.Close() }
func (c *sessConn) Closed() bool { return c.cli.IsClosed() }

// authServer answers PAUTH with a switchable status. With limit set it also
// counts session slots: PAUTH takes one, PCLOSE frees one.
type authServer struct {
	limit  int32
	held   atomic.Int32
	byes   atomic.Int32
	mute   atomic.Bool // receive PCLOSE without answering
	status atomic.Int32
	silent atomic.Bool
	auths  atomic.Int32
}

func (a *authServer) conn(t *testing.T) *sessConn {
	c := newAuthConn(t, func(st *smux.Stream) {
		defer st.Close()
		var p protocol.Proto
		if p.Read(st) != nil {
			return
		}
		if p.Type == protocol.PCLOSE {
			a.held.Add(-1)
			a.byes.Add(1)
			if a.mute.Load() {
				var b [1]byte
				st.Read(b[:])
				return
			}
			(&protocol.Proto{Type: protocol.PACK}).Write(st)
			return
		}
		if p.Type != protocol.PAUTH {
			return
		}
		a.auths.Add(1)
		if a.limit > 0 && a.held.Load() >= a.limit {
			(&protocol.Proto{Type: protocol.PACK, Status: protocol.AckBusy}).Write(st)
			return
		}
		a.held.Add(1)
		if a.silent.Load() {
			var b [1]byte
			st.Read(b[:]) // hold the stream until the client gives up
			return
		}
		(&protocol.Proto{Type: protocol.PACK, Status: byte(a.status.Load())}).Write(st)
	})
	return &sessConn{smuxConn: smuxConn{cli: c.(*smuxConn).cli}}
}

func accountCfg(conns int) *conf.Conf {
	c := &conf.Conf{Account: conf.ClientAccount{ID: "acct-1", Token: "secret-one"}}
	c.Transport.Conn = conns
	return c
}

// newLifecycleClient returns a client whose sessions authenticate against srv.
func newLifecycleClient(t *testing.T, conns int, srv *authServer) *Client {
	cfg := accountCfg(conns)
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tc := &timedConn{cfg: cfg}
	for _, s := range c.pool.slots {
		s.dial = func(ctx context.Context) (tnet.Conn, error) { return tc.setup(ctx, srv.conn(t)) }
		s.post = nil
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func refusalTimers(t *testing.T, lo, hi time.Duration) {
	ol, oh := refusedMin, refusedMax
	refusedMin, refusedMax = lo, hi
	t.Cleanup(func() { refusedMin, refusedMax = ol, oh })
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func within(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		buf := make([]byte, 1<<16)
		t.Fatalf("%s did not finish within %v\n%s", what, d, buf[:runtime.Stack(buf, true)])
	}
}

// Every terminal refusal must reach a visible state with one log line, fail
// streams at once, and heal without a restart when the account is restored.
func TestRefusedAccountIsVisibleAndRecovers(t *testing.T) {
	for status, reason := range map[byte]string{
		protocol.AckUnauthorized: "unauthorized", protocol.AckDisabled: "disabled",
		protocol.AckExpired: "expired", protocol.AckQuota: "quota",
	} {
		t.Run(reason, func(t *testing.T) {
			fastTimers(t)
			refusalTimers(t, 10*time.Millisecond, 20*time.Millisecond)
			srv := &authServer{}
			srv.status.Store(int32(status))
			c := newLifecycleClient(t, 2, srv)
			var mu sync.Mutex
			var lines []string
			c.account.logf = func(f string, a ...any) {
				mu.Lock()
				lines = append(lines, fmt.Sprintf(f, a...))
				mu.Unlock()
			}
			if err := c.Start(context.Background()); err != nil {
				t.Fatalf("a refused account must not stop the client: %v", err)
			}
			eventually(t, "both sessions refused repeatedly", func() bool {
				return srv.auths.Load() >= 6 && c.pool.slots[0].St() == StateRefused && c.pool.slots[1].St() == StateRefused
			})
			if c.Ready() {
				t.Fatal("ready while refused")
			}
			if got := c.Status().AccountRefused; got != reason {
				t.Fatalf("status reason %q want %q", got, reason)
			}
			start := time.Now()
			_, err := c.TCP(context.Background(), "example.com:80")
			var re *RefusedError
			if !errors.As(err, &re) || re.Status != status || time.Since(start) > openWaitMax/2 {
				t.Fatalf("stream while refused: err=%v after %v", err, time.Since(start))
			}
			if strings.Contains(err.Error(), "secret-one") {
				t.Fatal("token leaked")
			}
			mu.Lock()
			n := len(lines)
			mu.Unlock()
			if n != 1 {
				t.Fatalf("want exactly one log line, got %q", lines)
			}
			for i, r := range refusalReasons {
				if got := c.account.counts[i].Load(); (got > 0) != (r == reason) {
					t.Fatalf("counter %s = %d", r, got)
				}
			}

			srv.status.Store(int32(protocol.AckOK))
			eventually(t, "recovery after the account was restored", func() bool {
				return c.pool.slots[0].St() == StateHealthy && c.pool.slots[1].St() == StateHealthy
			})
			if c.Status().AccountRefused != "" || !c.Ready() {
				t.Fatal("refusal still reported after recovery")
			}
			mu.Lock()
			defer mu.Unlock()
			if len(lines) != 2 {
				t.Fatalf("want one line per transition, got %q", lines)
			}
		})
	}
}

// Refusals must use the slow pace, not the reconnect backoff.
func TestRefusedAccountIsNotHammered(t *testing.T) {
	fastTimers(t)
	refusalTimers(t, time.Hour, time.Hour)
	srv := &authServer{}
	srv.status.Store(int32(protocol.AckExpired))
	c := newLifecycleClient(t, 1, srv)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // ~20 dials at the reconnect pace
	if n := srv.auths.Load(); n != 1 {
		t.Fatalf("%d attempts, want 1", n)
	}
	within(t, 5*time.Second, "Close during a refusal wait", func() { c.Close() })
}

func TestRefusedBackoffBounds(t *testing.T) {
	for i := 0; i < 64; i++ {
		if d := refusedBackoff(i); d < refusedMin/2 || d > refusedMax {
			t.Fatalf("attempt %d: %v", i, d)
		}
	}
}

// Busy can be our own previous session: keep the normal reconnect pace.
func TestBusyIsNotATerminalRefusal(t *testing.T) {
	fastTimers(t)
	refusalTimers(t, time.Hour, time.Hour)
	srv := &authServer{}
	srv.status.Store(int32(protocol.AckBusy))
	c := newLifecycleClient(t, 1, srv)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "retries at reconnect pace", func() bool { return srv.auths.Load() >= 3 })
	if c.pool.slots[0].St() == StateRefused || c.Status().AccountRefused != "" {
		t.Fatal("busy reported as a refusal")
	}
	srv.status.Store(int32(protocol.AckOK))
	eventually(t, "recovery", c.Ready)
}

func TestReconnectAuthenticatesAgain(t *testing.T) {
	fastTimers(t)
	srv := &authServer{}
	c := newLifecycleClient(t, 1, srv)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if srv.auths.Load() != 1 || !c.Ready() {
		t.Fatalf("auths=%d ready=%v after start", srv.auths.Load(), c.Ready())
	}
	old := c.pool.slots[0].getConn().(*sessConn)
	old.cli.Close() // the server dropped the session
	eventually(t, "recovery", func() bool { return c.pool.slots[0].Recoveries.Load() == 1 })
	if srv.auths.Load() != 2 {
		t.Fatalf("auths=%d, the new session was not authenticated", srv.auths.Load())
	}
	if old.closes.Load() != 1 {
		t.Fatalf("old connection closed %d times, want 1", old.closes.Load())
	}
}

func TestUnreachableServerRecoversInBackground(t *testing.T) {
	fastTimers(t)
	oa := authTimeout
	authTimeout = 30 * time.Millisecond
	t.Cleanup(func() { authTimeout = oa })
	srv := &authServer{}
	srv.silent.Store(true)
	c := newLifecycleClient(t, 3, srv)
	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if c.Ready() {
		t.Fatal("ready without a session")
	}
	srv.silent.Store(false)
	eventually(t, "all sessions", func() bool {
		for _, s := range c.pool.slots {
			if s.St() != StateHealthy {
				return false
			}
		}
		return true
	})
}

func TestLocalSetupErrorIsFatalAtStart(t *testing.T) {
	c, _ := New(accountCfg(2))
	first := &fakeConn{}
	c.pool.slots[0].dial = func(context.Context) (tnet.Conn, error) { return first, nil }
	c.pool.slots[1].dial = func(context.Context) (tnet.Conn, error) {
		return nil, &localError{errors.New("no such device")}
	}
	if err := c.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "no such device") {
		t.Fatalf("err=%v", err)
	}
	if !first.closed.Load() {
		t.Fatal("first session leaked")
	}
}

// Cancelling must unblock an authentication that the server never answers.
func TestSetupHonoursCancellation(t *testing.T) {
	srv := &authServer{}
	srv.silent.Store(true)
	conn := srv.conn(t)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for srv.auths.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	within(t, 5*time.Second, "setup after cancel", func() {
		if _, err := (&timedConn{cfg: accountCfg(1)}).setup(ctx, conn); !errors.Is(err, context.Canceled) {
			t.Errorf("err=%v", err)
		}
	})
	if n := conn.closes.Load(); n != 1 {
		t.Fatalf("connection closed %d times, want 1", n)
	}
}

// A dial that completes after Close must be closed, not installed or leaked.
func TestConnectionDialledAfterCloseIsClosed(t *testing.T) {
	fastTimers(t)
	c, _ := New(accountCfg(1))
	late, dialling, release := &fakeConn{}, make(chan struct{}), make(chan struct{})
	first := &fakeConn{}
	var dials atomic.Int32
	c.pool.slots[0].dial = func(context.Context) (tnet.Conn, error) { // ignores ctx on purpose
		if dials.Add(1) == 1 {
			return first, nil
		}
		close(dialling)
		<-release
		return late, nil
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.pool.slots[0].fail(first, errors.New("gone"))
	<-dialling
	closed := make(chan struct{})
	go func() { c.Close(); close(closed) }()
	<-c.root.Done()
	close(release)
	within(t, 5*time.Second, "Close", func() { <-closed })
	if !late.closed.Load() {
		t.Fatal("late connection leaked")
	}
	if c.Ready() || c.pool.slots[0].getConn() != nil {
		t.Fatal("late connection installed after Close")
	}
}

func TestCancelledContextClosesClient(t *testing.T) {
	fastTimers(t)
	c, _ := New(accountCfg(1))
	conn := &fakeConn{}
	c.pool.slots[0].dial = func(context.Context) (tnet.Conn, error) { return conn, nil }
	ctx, cancel := context.WithCancel(context.Background())
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	eventually(t, "connection closed", conn.closed.Load)
	c.Close()
}

// The check-then-go race: many callers see the same failure at once.
func TestConcurrentFailuresRecoverOnce(t *testing.T) {
	fastTimers(t)
	ctx, cancel := context.WithCancel(context.Background())
	var dials atomic.Int32
	first := &fakeConn{}
	s := &slot{id: 1, ctx: ctx, conn: first, dial: func(context.Context) (tnet.Conn, error) { dials.Add(1); return &fakeConn{}, nil }}
	defer func() { cancel(); s.close() }()
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() { defer wg.Done(); s.fail(first, errors.New("x")) }()
	}
	wg.Wait()
	eventually(t, "recovery", func() bool { return s.Recoveries.Load() == 1 })
	time.Sleep(20 * time.Millisecond)
	if dials.Load() != 1 || s.St() != StateHealthy {
		t.Fatalf("dials=%d state=%v", dials.Load(), s.St())
	}
}

// Results of a replaced connection must not touch its successor.
func TestStaleResultsDoNotTouchTheNewSession(t *testing.T) {
	old, cur := &fakeConn{}, &fakeConn{}
	s := &slot{id: 1, conn: cur, dial: func(context.Context) (tnet.Conn, error) { return nil, errors.New("must not dial") }}
	s.fail(old, errors.New("late"))
	if s.missed(old) != 0 || s.healthy(old, time.Second) {
		t.Fatal("stale ping accepted")
	}
	if s.getConn() != tnet.Conn(cur) || cur.closed.Load() || s.St() != StateHealthy || s.fails.Load() != 0 || s.rttNs.Load() != 0 {
		t.Fatalf("new session disturbed: state=%v fails=%d", s.St(), s.fails.Load())
	}
}

// Close races with failures, opens and other Closes; everything must end and
// every connection ever dialled must be closed.
func TestCloseRacesWithRecoveryWithoutLeaks(t *testing.T) {
	fastTimers(t)
	before := runtime.NumGoroutine()
	for range 30 {
		c, _ := New(accountCfg(3))
		var mu sync.Mutex
		var all []*fakeConn
		for _, s := range c.pool.slots {
			s.post = nil
			s.dial = func(context.Context) (tnet.Conn, error) {
				f := &fakeConn{}
				mu.Lock()
				all = append(all, f)
				mu.Unlock()
				return f, nil
			}
		}
		if err := c.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for _, s := range c.pool.slots {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 50 {
					if cn := s.getConn(); cn != nil {
						s.fail(cn, errors.New("x"))
					}
					runtime.Gosched()
				}
			}()
		}
		for range 3 {
			wg.Add(1)
			go func() { defer wg.Done(); c.Close() }()
		}
		within(t, 10*time.Second, "Close under load", wg.Wait)
		mu.Lock()
		for i, f := range all {
			if !f.closed.Load() {
				t.Fatalf("connection %d/%d leaked", i, len(all))
			}
		}
		mu.Unlock()
	}
	eventually(t, "goroutines to end", func() bool { return runtime.NumGoroutine() <= before+2 })
}

// Health probes start before the client does.
func TestReadyAndStatusDuringStart(t *testing.T) {
	fastTimers(t)
	srv := &authServer{}
	c := newLifecycleClient(t, 4, srv)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				c.Ready()
				c.Status()
			}
		}
	}()
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	close(stop)
	<-done
	if !c.Ready() {
		t.Fatal("not ready")
	}
}

type closeStrm struct {
	fakeStrm
	closed *atomic.Bool
}

func (s closeStrm) Close() error { s.closed.Store(true); return nil }

func TestCloseClosesPooledUDPStreams(t *testing.T) {
	c, _ := New(accountCfg(1))
	var closed atomic.Bool
	c.udpPool.mu.Lock()
	c.udpPool.add(1, closeStrm{closed: &closed})
	c.udpPool.mu.Unlock()
	c.Close()
	if !closed.Load() {
		t.Fatal("pooled stream leaked")
	}
	c.udpPool.mu.Lock()
	defer c.udpPool.mu.Unlock()
	if c.udpPool.add(2, closeStrm{closed: &closed}) {
		t.Fatal("closed pool accepted a stream")
	}
}

type timeoutConn struct{ fakeConn }

func (*timeoutConn) OpenStrm() (tnet.Strm, error) { return nil, smux.ErrTimeout }

// Congestion that delays a new stream must not kill the busy session.
func TestOpenTimeoutKeepsBusySession(t *testing.T) {
	fastTimers(t)
	c := &timeoutConn{}
	s := &slot{id: 1, conn: c, dial: func(context.Context) (tnet.Conn, error) { return nil, errors.New("must not dial") }}
	s.active.Store(1)
	if _, err := (&pool{slots: []*slot{s}}).open(context.Background()); !errors.Is(err, ErrNoSession) {
		t.Fatalf("err=%v", err)
	}
	if c.closed.Load() || s.getConn() == nil {
		t.Fatal("busy session replaced because a new stream timed out")
	}
}

func TestCloseSignsOffEverySession(t *testing.T) {
	fastTimers(t)
	srv := &authServer{}
	c := newLifecycleClient(t, 3, srv)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if n := srv.byes.Load(); n != 3 {
		t.Fatalf("%d sign-offs, want 3", n)
	}
	c.Close()
	if n := srv.byes.Load(); n != 3 {
		t.Fatalf("second Close signed off again (%d)", n)
	}
}

// Only a connection that passed PAUTH may send PCLOSE.
func TestNoSignOffWithoutAuthentication(t *testing.T) {
	fastTimers(t)
	refusalTimers(t, time.Hour, time.Hour)
	srv := &authServer{}
	srv.status.Store(int32(protocol.AckDisabled))
	c := newLifecycleClient(t, 1, srv)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if srv.byes.Load() != 0 {
		t.Fatal("sign-off after a refusal")
	}
	noAccount := &conf.Conf{}
	noAccount.Transport.Conn = 1
	if c, _ := New(noAccount); c.pool.slots[0].bye != nil {
		t.Fatal("sign-off configured without an account")
	}
}

// The sign-offs run side by side and a silent server cannot delay shutdown.
func TestSignOffIsBounded(t *testing.T) {
	fastTimers(t)
	srv := &authServer{}
	srv.mute.Store(true)
	c := newLifecycleClient(t, 8, srv)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	within(t, 10*time.Second, "Close", func() { c.Close() })
	if d := time.Since(start); d < byeTimeout || d > 4*byeTimeout {
		t.Fatalf("Close took %v with byeTimeout %v", d, byeTimeout)
	}
}

// max_sessions=1 and a restart: after a clean exit the slot is free at once.
// After a crash the server still holds it and answers busy; the new client must
// get in by itself, at the reconnect pace, once the slot is released.
func TestRestartWithOneSessionSlot(t *testing.T) {
	fastTimers(t)
	refusalTimers(t, time.Hour, time.Hour) // the slow pace would fail the test
	srv := &authServer{limit: 1}
	first := newLifecycleClient(t, 1, srv)
	if err := first.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	first.Close()
	second := newLifecycleClient(t, 1, srv)
	if err := second.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !second.Ready() || srv.auths.Load() != 2 {
		t.Fatalf("clean restart: ready=%v after %d attempts", second.Ready(), srv.auths.Load())
	}

	// crash: the process is gone without a word
	second.pool.slots[0].bye = nil
	second.Close()
	third := newLifecycleClient(t, 1, srv)
	if err := third.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "several busy answers", func() bool { return srv.auths.Load() >= 5 })
	if third.Ready() || third.pool.slots[0].St() != StateRecovering {
		t.Fatalf("state %v while the slot is taken", third.pool.slots[0].St())
	}
	srv.held.Store(0) // the server noticed that the old session is dead
	eventually(t, "recovery", third.Ready)
}

// The reported refusal must follow the present: consumers such as the macOS
// helper wait on it and would otherwise never react to a network failure.
func TestRefusalIsNotReportedDuringNetworkFailure(t *testing.T) {
	fastTimers(t)
	refusalTimers(t, 10*time.Millisecond, 20*time.Millisecond)
	c, _ := New(accountCfg(1))
	t.Cleanup(func() { c.Close() })
	var lines atomic.Int32
	c.account.logf = func(string, ...any) { lines.Add(1) }
	var offline atomic.Bool
	c.pool.slots[0].dial = func(context.Context) (tnet.Conn, error) {
		if offline.Load() {
			return nil, errors.New("network is down")
		}
		return nil, &RefusedError{Status: protocol.AckExpired}
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	refused := func() bool { return c.Status().AccountRefused == "expired" }
	eventually(t, "refusal", refused)
	offline.Store(true)
	eventually(t, "refusal to clear", func() bool { return c.Status().AccountRefused == "" })
	offline.Store(false)
	eventually(t, "refusal again", refused)
	if lines.Load() != 1 {
		t.Fatalf("%d log lines for one unresolved refusal", lines.Load())
	}
}
