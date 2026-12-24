package accounts

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/conf"
)

func mkAccount(id, token string, modify func(*conf.Account)) conf.Account {
	h := sha256.Sum256([]byte(token))
	a := conf.Account{ID: id, TokenSHA256: "", Hash: h, HashSet: true}
	if modify != nil {
		modify(&a)
	}
	return a
}

func TestAuthenticateLifecycle(t *testing.T) {
	mgr, err := New(conf.Accounts{Enabled: true, Require: true, List: []conf.Account{
		mkAccount("good", "secret-good", nil),
		mkAccount("disabled", "secret-off", func(a *conf.Account) { a.Disabled = true }),
		mkAccount("expired", "secret-exp", func(a *conf.Account) { a.Expiry = time.Now().Add(-time.Minute) }),
		mkAccount("limited", "secret-lim", func(a *conf.Account) { a.MaxSessions = 1 }),
	}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := mgr.Authenticate("good", "secret-good")
	if err != nil || !s.Authenticated() || s.AccountID() != "good" {
		t.Fatalf("good auth: %v %+v", err, s)
	}
	if _, err := mgr.Authenticate("good", "wrong"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong token: %v", err)
	}
	if _, err := mgr.Authenticate("missing", "x"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("missing account: %v", err)
	}
	if _, err := mgr.Authenticate("disabled", "secret-off"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	if _, err := mgr.Authenticate("expired", "secret-exp"); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	s2, err := mgr.Authenticate("limited", "secret-lim")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Authenticate("limited", "secret-lim"); !errors.Is(err, ErrSessionLimit) {
		t.Fatalf("max sessions: %v", err)
	}
	if got := mgr.AuthFailures.Load(); got != 5 {
		t.Fatalf("auth failures = %d want 5", got)
	}
	if got := mgr.ActiveSessions(); got != 2 {
		t.Fatalf("active sessions = %d want 2", got)
	}
	mgr.Close(s)
	mgr.Close(s2)
	if got := mgr.ActiveSessions(); got != 0 {
		t.Fatalf("active after close = %d", got)
	}
}

func TestAcquireStreamLimitsAndGlobalCap(t *testing.T) {
	mgr, _ := New(conf.Accounts{Enabled: true, Require: true, List: []conf.Account{
		mkAccount("a", "tok-a", func(a *conf.Account) { a.MaxStreams = 2 }),
	}})
	s, err := mgr.Authenticate("a", "tok-a")
	if err != nil {
		t.Fatal(err)
	}
	var global atomic.Int64
	add := func() int64 { return global.Add(1) }
	sub := func() { global.Add(-1) }
	rel1, err := mgr.AcquireStream(s, 2, add, sub)
	if err != nil {
		t.Fatal(err)
	}
	rel2, err := mgr.AcquireStream(s, 2, add, sub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.AcquireStream(s, 2, add, sub); !errors.Is(err, ErrStreamLimit) {
		t.Fatalf("account limit: %v", err)
	}
	rel1()
	// Re-acquire after release.
	rel3, err := mgr.AcquireStream(s, 2, add, sub)
	if err != nil {
		t.Fatal(err)
	}
	rel2()
	rel3()
	if global.Load() != 0 {
		t.Fatalf("global counter leaked: %d", global.Load())
	}

	// Global cap with an unlimited account.
	mgr2, _ := New(conf.Accounts{Enabled: true, List: []conf.Account{mkAccount("u", "tok-u", nil)}})
	su, _ := mgr2.Authenticate("u", "tok-u")
	global.Store(0)
	g1, err := mgr2.AcquireStream(su, 1, add, sub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr2.AcquireStream(su, 1, add, sub); !errors.Is(err, ErrStreamLimit) {
		t.Fatalf("global cap: %v", err)
	}
	g1()
	if global.Load() != 0 {
		t.Fatalf("global leaked: %d", global.Load())
	}

	// Expired mid-session denies new streams.
	s.acct.expires = time.Now().Add(-time.Second)
	if _, err := mgr.AcquireStream(s, 0, add, sub); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired mid-session: %v", err)
	}
}

func TestSweepClosesExpiredSession(t *testing.T) {
	mgr, _ := New(conf.Accounts{Enabled: true, List: []conf.Account{
		mkAccount("a", "tok-a", nil),
	}})
	s, err := mgr.Authenticate("a", "tok-a")
	if err != nil {
		t.Fatal(err)
	}
	var closed atomic.Int32
	mgr.RegisterCloser(s, closeFunc(func() error { closed.Add(1); return nil }))
	if n := mgr.Sweep(); n != 0 {
		t.Fatalf("premature sweep %d", n)
	}
	s.acct.expires = time.Now().Add(-time.Second)
	if n := mgr.Sweep(); n != 1 {
		t.Fatalf("sweep closed %d want 1", n)
	}
	if closed.Load() != 1 {
		t.Fatalf("closer calls = %d", closed.Load())
	}
	if mgr.ActiveSessions() != 0 {
		t.Fatal("session still registered after sweep")
	}
}

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

func TestExitAllowListAndBandwidth(t *testing.T) {
	mgr, _ := New(conf.Accounts{Enabled: true, List: []conf.Account{
		mkAccount("a", "tok-a", func(a *conf.Account) {
			a.AllowedExits = []string{"de-1"}
			a.Allowed = map[string]struct{}{"de-1": {}}
			a.BandwidthKbps = 8 // 1000 bytes/s
		}),
	}})
	s, _ := mgr.Authenticate("a", "tok-a")
	if !s.ExitAllowed("de-1") || s.ExitAllowed("us-1") {
		t.Fatal("exit allow-list not enforced")
	}
	ctx := context.Background()
	start := time.Now()
	if err := s.WaitBytes(ctx, 3000); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if elapsed < 1500*time.Millisecond {
		t.Fatalf("bandwidth shaping too fast: %v", elapsed)
	}
	if mgr.LimitedBytes.Load() == 0 {
		t.Fatal("limited counter not incremented")
	}
	// Context cancellation must unblock.
	ctx2, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := s.WaitBytes(ctx2, 3000); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancel wait: %v", err)
	}
}

// D1: the bandwidth limit belongs to the account. A second session must share
// the first one's budget instead of getting its own.
func TestBandwidthSharedAcrossSessions(t *testing.T) {
	mgr, _ := New(conf.Accounts{Enabled: true, List: []conf.Account{
		mkAccount("a", "tok-a", func(a *conf.Account) { a.BandwidthKbps = 80 }), // 10000 bytes/s
	}})
	s1, err := mgr.Authenticate("a", "tok-a")
	if err != nil {
		t.Fatal(err)
	}
	s2, err := mgr.Authenticate("a", "tok-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.WaitBytes(context.Background(), 10000); err != nil { // the whole burst
		t.Fatal(err)
	}
	start := time.Now()
	if err := s2.WaitBytes(context.Background(), 8000); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 500*time.Millisecond {
		t.Fatalf("second session got its own budget: waited only %v", d)
	}
}
