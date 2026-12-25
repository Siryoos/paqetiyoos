package accounts

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/conf"
)

// fakeConn has been silent for the given time and is replaceable from 10 s on.
type fakeConn struct {
	silent time.Duration
	closed atomic.Bool
}

func (c *fakeConn) Close() error { c.closed.Store(true); return nil }

func (c *fakeConn) Silence() (time.Duration, bool) { return c.silent, c.silent >= 10*time.Second }

func TestSilentSessionIsReplaced(t *testing.T) {
	limit := func(a *conf.Account) { a.MaxSessions = 2 }
	m, err := New(conf.Accounts{Enabled: true, List: []conf.Account{mkAccount("a", "tok-a", limit), mkAccount("b", "tok-b", limit)}})
	if err != nil {
		t.Fatal(err)
	}
	auth := func(id string, silent time.Duration) (*fakeConn, *Session, error) {
		c := &fakeConn{silent: silent}
		s, err := m.Authenticate(id, "tok-"+id, c)
		return c, s, err
	}
	must := func(id string, silent time.Duration) (*fakeConn, *Session) {
		t.Helper()
		c, s, err := auth(id, silent)
		if err != nil {
			t.Fatal(err)
		}
		return c, s
	}

	other, _ := must("b", time.Hour)
	live, _ := must("a", 9*time.Second)
	short, _ := must("a", 11*time.Second)
	if _, err := m.Authenticate("a", "wrong", &fakeConn{}); !errors.Is(err, ErrUnauthorized) || short.closed.Load() {
		t.Fatalf("wrong token: err %v, session closed %v", err, short.closed.Load())
	}
	long, longSess := must("a", 20*time.Second) // replaces short, the only silent one
	if !short.closed.Load() || live.closed.Load() {
		t.Fatalf("closed: silent %v, live %v", short.closed.Load(), live.closed.Load())
	}
	live.silent = 12 * time.Second
	must("a", 0) // both are silent now: the longest goes
	if !long.closed.Load() || live.closed.Load() {
		t.Fatalf("closed: longest %v, shorter %v", long.closed.Load(), live.closed.Load())
	}
	m.Release(longSess) // its handler ends later and must not free a second slot
	live.silent = 0
	if _, _, err := auth("a", 0); !errors.Is(err, ErrSessionLimit) {
		t.Fatalf("live sessions must keep their slots: %v", err)
	}
	if other.closed.Load() || live.closed.Load() {
		t.Fatal("closed a live session or one of another account")
	}
	if n := m.ActiveSessions(); n != 3 || m.Replaced.Load() != 2 {
		t.Fatalf("%d sessions, %d replaced", n, m.Replaced.Load())
	}
}

func TestLoweredSessionLimitClosesExcess(t *testing.T) {
	m, err := New(conf.Accounts{Enabled: true, StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	generation := int64(0)
	put := func(id string, limit int) {
		t.Helper()
		generation++
		sum := sha256.Sum256([]byte("tok"))
		if _, _, err := m.Put(id, Spec{Generation: generation, TokenSHA256: []string{hex.EncodeToString(sum[:])}, MaxSessions: limit}); err != nil {
			t.Fatal(err)
		}
	}
	put("a", 4)
	put("b", 4)
	auth := func(id string, silent time.Duration) *fakeConn {
		t.Helper()
		c := &fakeConn{silent: silent}
		if _, err := m.Authenticate(id, "tok", c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	oldest, silent, middle, newest := auth("a", 0), auth("a", 11*time.Second), auth("a", 0), auth("a", 0)
	other := []*fakeConn{auth("b", 0), auth("b", 0)}
	open := func(step string, want ...bool) {
		t.Helper()
		for i, c := range []*fakeConn{oldest, silent, middle, newest} {
			if c.closed.Load() == want[i] {
				t.Fatalf("%s: session %d closed=%v", step, i, c.closed.Load())
			}
		}
		if other[0].closed.Load() || other[1].closed.Load() {
			t.Fatalf("%s: a session of another account was closed", step)
		}
	}

	put("a", 3) // the silent one goes first
	open("three", true, false, true, true)
	put("a", 1) // then the newest
	open("one", true, false, false, false)
	if n := m.ActiveSessions(); n != 3 {
		t.Fatalf("%d sessions", n)
	}
	if _, err := m.Authenticate("a", "tok", &fakeConn{}); !errors.Is(err, ErrSessionLimit) {
		t.Fatalf("limit after lowering: %v", err)
	}
	put("a", 0) // no limit closes nothing
	open("unlimited", true, false, false, false)
}
