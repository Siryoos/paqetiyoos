package accounts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/conf"
)

func openState(t *testing.T, dir string) *Manager {
	t.Helper()
	m, err := New(conf.Accounts{Enabled: true, Require: true, StateDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m
}

func tokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func spec(gen int64, mod func(*Spec)) Spec {
	s := Spec{Generation: gen, TokenSHA256: []string{tokenHash("tok")}}
	if mod != nil {
		mod(&s)
	}
	return s
}

func mustPut(t *testing.T, m *Manager, id string, s Spec) Doc {
	t.Helper()
	d, _, err := m.Put(id, s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// login authenticates and reports through the returned flag when the
// connection is closed.
func login(t *testing.T, m *Manager, id, token string) (*Session, *atomic.Bool) {
	t.Helper()
	closed := new(atomic.Bool)
	s, err := m.Authenticate(id, token, closeFunc(func() error { closed.Store(true); return nil }))
	if err != nil {
		t.Fatal(err)
	}
	return s, closed
}

func ptr[T any](v T) *T { return &v }

func TestPutGenerationRules(t *testing.T) {
	m := openState(t, t.TempDir())
	if _, created, err := m.Put("a", spec(5, nil)); err != nil || !created {
		t.Fatalf("create: created=%v err=%v", created, err)
	}
	equal := spec(5, func(s *Spec) { s.TokenSHA256[0] = strings.ToUpper(s.TokenSHA256[0]); s.AllowedExits = []string{} })
	if _, created, err := m.Put("a", equal); err != nil || created {
		t.Fatalf("identical body must be a no-op: created=%v err=%v", created, err)
	}
	var gen *GenerationError
	if _, _, err := m.Put("a", spec(5, func(s *Spec) { s.Disabled = true })); !errors.Is(err, ErrConflict) || !errors.As(err, &gen) || gen.Stored != 5 {
		t.Fatalf("same generation, other body: %v", err)
	}
	if _, _, err := m.Put("a", spec(4, nil)); !errors.Is(err, ErrStale) || !errors.As(err, &gen) || gen.Stored != 5 {
		t.Fatalf("older generation: %v", err)
	}
	if d, created, err := m.Put("a", spec(6, func(s *Spec) { s.MaxStreams = 9 })); err != nil || created || d.MaxStreams != 9 || d.Generation != 6 {
		t.Fatalf("update: %+v created=%v err=%v", d, created, err)
	}
	for name, bad := range map[string]Spec{
		"generation 0":   spec(0, nil),
		"no token":       {Generation: 7},
		"three tokens":   spec(7, func(s *Spec) { s.TokenSHA256 = []string{tokenHash("1"), tokenHash("2"), tokenHash("3")} }),
		"bad hash":       spec(7, func(s *Spec) { s.TokenSHA256 = []string{"abc"} }),
		"negative limit": spec(7, func(s *Spec) { s.MaxSessions = -1 }),
		"bad exit":       spec(7, func(s *Spec) { s.AllowedExits = []string{"Not A Tag"} }),
	} {
		if _, _, err := m.Put("a", bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := m.Put("../a", spec(1, nil)); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad id: %v", err)
	}
}

func TestDeleteKeepsTombstoneAndCounters(t *testing.T) {
	m := openState(t, t.TempDir())
	mustPut(t, m, "a", spec(2, nil))
	s, closed := login(t, m, "a", "tok")
	s.AddUp(10)
	s.AddDown(20)

	if _, err := m.Delete("a", 1); !errors.Is(err, ErrStale) {
		t.Fatalf("stale delete: %v", err)
	}
	if _, err := m.Delete("a", 2); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete with the live generation: %v", err)
	}
	if d, err := m.Delete("a", 3); err != nil || !d.Deleted || d.Up != 10 || d.Down != 20 {
		t.Fatalf("delete: %+v %v", d, err)
	}
	if !closed.Load() {
		t.Fatal("session survived the delete")
	}
	if _, err := m.Authenticate("a", "tok", nil); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("deleted account: %v", err)
	}
	s.AddDown(5) // a stream that was still closing
	u, err := m.Usage()
	if err != nil || len(u.Accounts) != 1 || u.Accounts[0] != (AccountUsage{"a", 10, 25, true}) {
		t.Fatalf("usage: %+v %v", u, err)
	}
	for _, g := range []int64{1, 3} {
		if _, err := m.Delete("a", g); err != nil {
			t.Fatalf("deleting an absent account must succeed: %v", err)
		}
	}
	if _, _, err := m.Put("a", spec(2, nil)); !errors.Is(err, ErrStale) {
		t.Fatalf("a late PUT revived the account: %v", err)
	}
	if d, created, err := m.Put("a", spec(4, nil)); err != nil || !created || d.Deleted || d.Up != 10 || d.Down != 25 {
		t.Fatalf("re-create must continue the counters: %+v created=%v %v", d, created, err)
	}

	if _, err := m.Delete("never-seen", 8); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Put("never-seen", spec(7, nil)); !errors.Is(err, ErrStale) {
		t.Fatalf("a PUT older than the delete was applied: %v", err)
	}
}

func TestStateSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	m := openState(t, dir)
	mustPut(t, m, "a", spec(3, func(s *Spec) {
		s.QuotaTotalBytes = ptr(uint64(1000))
		s.ExpiresAt = ptr(time.Date(2099, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600)))
		s.AllowedExits = []string{"de"}
		s.MaxSessions = 2
	}))
	mustPut(t, m, "gone", spec(1, nil))
	if _, err := m.Delete("gone", 2); err != nil {
		t.Fatal(err)
	}
	s, _ := login(t, m, "a", "tok")
	s.AddUp(100)
	m.Release(s)
	before, err := m.List()
	if err != nil {
		t.Fatal(err)
	}
	instance, epoch := m.Identity()
	s.AddUp(11) // saved by Close
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"tok"`) {
		t.Fatal("plaintext token in the state file")
	}
	if fi, _ := os.Stat(filepath.Join(dir, stateFile)); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v", fi.Mode())
	}

	m2 := openState(t, dir)
	if i, e := m2.Identity(); i != instance || e != epoch {
		t.Fatal("a restart must keep the instance id and the epoch")
	}
	before[0].Up += 11
	after, err := m2.List()
	if err != nil {
		t.Fatal(err)
	}
	x, _ := json.Marshal(before)
	y, _ := json.Marshal(after)
	if string(x) != string(y) {
		t.Fatalf("state changed across the restart:\n%s\n%s", x, y)
	}
	if s, err := m2.Authenticate("a", "tok", nil); err != nil || !s.ExitAllowed("de") || s.ExitAllowed("gb") {
		t.Fatalf("restored account unusable: %v", err)
	}
	if _, created, err := m2.Put("a", spec(3, func(s *Spec) {
		s.QuotaTotalBytes = ptr(uint64(1000))
		s.ExpiresAt = ptr(time.Date(2099, 1, 2, 2, 4, 5, 0, time.UTC))
		s.AllowedExits = []string{"de", "de"}
		s.MaxSessions = 2
	})); err != nil || created {
		t.Fatalf("the same state pushed after a restart must be a no-op: %v", err)
	}
}

// A damaged state file must stop the server and must be left as it is.
func TestCorruptStateFailsClosed(t *testing.T) {
	dir := t.TempDir()
	m := openState(t, dir)
	mustPut(t, m, "a", spec(1, nil))
	instance, _ := m.Identity()
	m.Close()
	path := filepath.Join(dir, stateFile)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"empty":            "",
		"truncated":        string(good[:len(good)/2]),
		"trailing data":    string(good) + "{}",
		"unknown field":    strings.Replace(string(good), `"version"`, `"x":1,"version"`, 1),
		"other version":    strings.Replace(string(good), `"version":1`, `"version":2`, 1),
		"negative counter": strings.Replace(string(good), `"up":0`, `"up":-1`, 1),
		"bad hash":         strings.Replace(string(good), tokenHash("tok"), "00", 1),
		"other instance":   strings.Replace(string(good), instance, "00000000-0000-4000-8000-000000000000", 1),
	} {
		if bad == string(good) {
			t.Fatalf("%s: test did not change the file", name)
		}
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if m, err := New(conf.Accounts{Enabled: true, StateDir: dir}); err == nil {
			m.Close()
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), stateFile) {
			t.Errorf("%s: unclear error: %v", name, err)
		}
		if b, _ := os.ReadFile(path); string(b) != bad {
			t.Errorf("%s: the damaged file was overwritten", name)
		}
	}
}

func TestLostStateStartsNewEpoch(t *testing.T) {
	dir := t.TempDir()
	m := openState(t, dir)
	mustPut(t, m, "a", spec(1, nil))
	instance, epoch := m.Identity()
	if _, err := New(conf.Accounts{Enabled: true, StateDir: dir}); err == nil {
		t.Fatal("a state directory in use must be refused")
	}
	m.Close()
	if err := os.Remove(filepath.Join(dir, stateFile)); err != nil {
		t.Fatal(err)
	}
	m2 := openState(t, dir)
	i, e := m2.Identity()
	if i != instance || e == epoch || m2.Configured() != 0 {
		t.Fatalf("lost state: instance kept=%v, new epoch=%v, accounts=%d", i == instance, e != epoch, m2.Configured())
	}
}

// Whatever is served must already be on disk.
func TestCountersArePersistedBeforeServed(t *testing.T) {
	dir := t.TempDir()
	m := openState(t, dir)
	mustPut(t, m, "a", spec(1, nil))
	s, _ := login(t, m, "a", "tok")
	onDisk := func() uint64 {
		b, err := os.ReadFile(filepath.Join(dir, stateFile))
		if err != nil {
			t.Fatal(err)
		}
		st, err := decodeState(b)
		if err != nil {
			t.Fatal(err)
		}
		return st.Accounts[0].Up
	}
	serve := map[string]func() (uint64, error){
		"usage": func() (uint64, error) {
			u, err := m.Usage()
			if err != nil {
				return 0, err
			}
			return u.Accounts[0].Up, nil
		},
		"get":  func() (uint64, error) { d, err := m.Get("a"); return d.Up, err },
		"put":  func() (uint64, error) { d, _, err := m.Put("a", spec(1, nil)); return d.Up, err },
		"list": func() (uint64, error) { l, err := m.List(); return l[0].Up, err },
	}
	want := uint64(0)
	for name, f := range serve {
		s.AddUp(7)
		want += 7
		if got, err := f(); err != nil || got != want || onDisk() != want {
			t.Fatalf("%s: served %d, on disk %d, want %d (%v)", name, got, onDisk(), want, err)
		}
	}

	// If the write fails nothing is served and nothing is applied.
	path := filepath.Join(dir, stateFile)
	os.Remove(path)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	s.AddUp(1)
	if _, err := m.Usage(); !errors.Is(err, ErrState) {
		t.Fatalf("usage served without persisting it: %v", err)
	}
	if _, _, err := m.Put("a", spec(2, func(s *Spec) { s.Disabled = true })); !errors.Is(err, ErrState) {
		t.Fatalf("put acknowledged without persisting it: %v", err)
	}
	if m.current("a").Generation != 1 || m.FlushFailures.Load() == 0 {
		t.Fatal("failed put must not be applied and must be counted")
	}
	os.Remove(path)
	if u, err := m.Usage(); err != nil || u.Accounts[0].Up != want+1 {
		t.Fatalf("no recovery after the disk came back: %+v %v", u, err)
	}
}

func TestPutClosesOnlySessionsNoLongerPermitted(t *testing.T) {
	for name, tc := range map[string]struct {
		mod    func(*Spec)
		closes bool
		status string
	}{
		"disabled":      {func(s *Spec) { s.Disabled = true }, true, "disabled"},
		"expired":       {func(s *Spec) { s.ExpiresAt = ptr(time.Now().Add(-time.Second)) }, true, "expired"},
		"over quota":    {func(s *Spec) { s.QuotaTotalBytes = ptr(uint64(50)) }, true, "quota_exceeded"},
		"token removed": {func(s *Spec) { s.TokenSHA256 = []string{tokenHash("new")} }, true, "active"},
		"token overlap": {func(s *Spec) { s.TokenSHA256 = append(s.TokenSHA256, tokenHash("new")) }, false, "active"},
		"other limits":  {func(s *Spec) { s.MaxSessions, s.MaxStreams, s.QuotaTotalBytes = 1, 1, ptr(uint64(51)) }, false, "active"},
	} {
		t.Run(name, func(t *testing.T) {
			m := openState(t, t.TempDir())
			mustPut(t, m, "a", spec(1, nil))
			mustPut(t, m, "b", spec(1, nil))
			sa, closedA := login(t, m, "a", "tok")
			_, closedB := login(t, m, "b", "tok")
			sa.AddDown(50)
			d := mustPut(t, m, "a", spec(2, tc.mod))
			if closedA.Load() != tc.closes || d.Status != tc.status {
				t.Fatalf("closed=%v status=%s", closedA.Load(), d.Status)
			}
			if want := map[bool]int{true: 0, false: 1}[tc.closes]; d.ActiveSessions != want {
				t.Fatalf("active sessions %d want %d", d.ActiveSessions, want)
			}
			if closedB.Load() {
				t.Fatal("another account's session was closed")
			}
		})
	}
}

func TestQuota(t *testing.T) {
	m := openState(t, t.TempDir())
	mustPut(t, m, "a", spec(1, func(s *Spec) { s.QuotaTotalBytes = ptr(uint64(100)) }))
	s, closed := login(t, m, "a", "tok")
	s.AddUp(60)
	if err := s.CheckQuota(); err != nil {
		t.Fatal(err)
	}
	s.AddDown(40)
	if err := s.CheckQuota(); !errors.Is(err, ErrQuota) {
		t.Fatalf("quota is up + down: %v", err)
	}
	if _, err := m.AcquireStream(s); !errors.Is(err, ErrQuota) {
		t.Fatalf("stream over quota: %v", err)
	}
	if m.Sweep() != 1 || !closed.Load() {
		t.Fatal("over-quota session not closed")
	}
	if _, err := m.Authenticate("a", "tok", nil); !errors.Is(err, ErrQuota) {
		t.Fatalf("auth over quota: %v", err)
	}
	if m.QuotaRejections.Load() != 2 {
		t.Fatalf("quota rejections = %d", m.QuotaRejections.Load())
	}
	mustPut(t, m, "a", spec(2, func(s *Spec) { s.QuotaTotalBytes = ptr(uint64(200)) }))
	if _, err := m.Authenticate("a", "tok", nil); err != nil {
		t.Fatalf("after a top-up: %v", err)
	}
}

func TestBandwidthChangeAppliesToLiveSession(t *testing.T) {
	m := openState(t, t.TempDir())
	mustPut(t, m, "a", spec(1, func(s *Spec) { s.BandwidthKbps = 8 })) // 1000 bytes/s
	s, _ := login(t, m, "a", "tok")
	if err := s.WaitBytes(context.Background(), 1500); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.WaitBytes(context.Background(), 1000*60) }() // a minute at the old rate
	time.Sleep(50 * time.Millisecond)
	mustPut(t, m, "a", spec(2, nil))
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("removing the limit did not release a waiting stream")
	}
}

// Without the token, every account must look the same as one that does not exist.
func TestStatusIsNotRevealedWithoutToken(t *testing.T) {
	m := openState(t, t.TempDir())
	mustPut(t, m, "active", spec(1, nil))
	mustPut(t, m, "disabled", spec(1, func(s *Spec) { s.Disabled = true }))
	mustPut(t, m, "expired", spec(1, func(s *Spec) { s.ExpiresAt = ptr(time.Now().Add(-time.Hour)) }))
	mustPut(t, m, "quota", spec(1, func(s *Spec) { s.QuotaTotalBytes = ptr(uint64(0)) }))
	for _, id := range []string{"active", "disabled", "expired", "quota", "missing"} {
		if _, err := m.Authenticate(id, "wrong", nil); err != ErrUnauthorized {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// Once a PUT that disables the account has returned, no session may be left,
// however the logins raced with it.
func TestPutRacingAuthenticate(t *testing.T) {
	m := openState(t, t.TempDir())
	for round := range int64(30) {
		mustPut(t, m, "a", spec(2*round+1, nil))
		var opened, closed atomic.Int64
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 8 {
			wg.Go(func() {
				<-start
				if _, err := m.Authenticate("a", "tok", closeFunc(func() error { closed.Add(1); return nil })); err == nil {
					opened.Add(1)
				}
			})
		}
		close(start)
		d := mustPut(t, m, "a", spec(2*round+2, func(s *Spec) { s.Disabled = true }))
		wg.Wait()
		if d.ActiveSessions != 0 || m.ActiveSessions() != 0 || opened.Load() != closed.Load() {
			t.Fatalf("round %d: %d sessions left, %d opened, %d closed", round, m.ActiveSessions(), opened.Load(), closed.Load())
		}
	}
}

func TestAllowanceNeverGoesBelowZero(t *testing.T) {
	m := openState(t, t.TempDir())
	mustPut(t, m, "a", spec(1, func(s *Spec) { s.QuotaTotalBytes = ptr(uint64(100)) }))
	s, _ := login(t, m, "a", "tok")
	s.AddUp(30)
	if al := s.Allowance(); al.Up != 30 || *al.RemainingBytes != 70 || al.ExpiresAt != nil {
		t.Fatalf("%+v", al)
	}
	s.AddDown(90)
	if al := s.Allowance(); *al.RemainingBytes != 0 {
		t.Fatalf("remaining %d", *al.RemainingBytes)
	}
}
