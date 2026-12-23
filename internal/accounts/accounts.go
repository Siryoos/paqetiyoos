// Package accounts implements server-side account authentication, lifecycle
// checks and per-account resource isolation (sessions, streams, bandwidth,
// exit allow-lists). It is used only when accounts.enabled is configured.
package accounts

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/conf"
)

var (
	ErrUnauthorized = errors.New("account authentication failed")
	ErrDisabled     = errors.New("account disabled")
	ErrExpired      = errors.New("account expired")
	ErrStreamLimit  = errors.New("account stream limit reached")
	ErrSessionLimit = errors.New("account session limit reached")
	ErrExitDenied   = errors.New("exit not allowed for account")
)

type account struct {
	id          string
	hash        [32]byte
	disabled    bool
	expires     time.Time
	maxStreams  int
	maxSessions int
	bandwidth   int // bytes per second, 0 = unlimited
	allowed     map[string]struct{}
	streams     atomic.Int64
	sessions    atomic.Int64
}

// Session is an authenticated transport session bound to one account. It is
// safe for concurrent use by the stream goroutines of a single KCP connection.
type Session struct {
	mgr    *Manager
	acct   *account
	mu     sync.Mutex
	closer io.Closer
	closed bool
	bucket *bucket
}

// Manager owns configured accounts. All methods are safe for concurrent use.
type Manager struct {
	accounts map[string]*account
	enabled  bool
	require  bool
	now      func() time.Time

	AuthOK       atomic.Int64
	AuthFailures atomic.Int64
	Rejected     atomic.Int64
	LimitedBytes atomic.Int64

	mu       sync.Mutex
	sessions map[*Session]struct{}
}

// New builds a Manager from validated configuration.
func New(cfg conf.Accounts) (*Manager, error) {
	m := &Manager{
		accounts: make(map[string]*account, len(cfg.List)),
		enabled:  cfg.Enabled,
		require:  cfg.Require,
		now:      time.Now,
		sessions: make(map[*Session]struct{}),
	}
	for i := range cfg.List {
		c := &cfg.List[i]
		if !c.HashSet {
			return nil, fmt.Errorf("account %q has no token hash", c.ID)
		}
		a := &account{
			id:          c.ID,
			hash:        c.Hash,
			disabled:    c.Disabled,
			expires:     c.Expiry,
			maxStreams:  c.MaxStreams,
			maxSessions: c.MaxSessions,
			bandwidth:   c.BandwidthKbps * 1000 / 8,
			allowed:     c.Allowed,
		}
		m.accounts[c.ID] = a
	}
	return m, nil
}

// Enabled reports whether accounts mode is active.
func (m *Manager) Enabled() bool { return m != nil && m.enabled }

// Require reports whether unauthenticated proxy streams are refused.
func (m *Manager) Require() bool { return m != nil && m.require }

// Configured returns the number of configured accounts (bounded cardinality).
func (m *Manager) Configured() int {
	if m == nil {
		return 0
	}
	return len(m.accounts)
}

// ActiveSessions returns authenticated sessions currently registered.
func (m *Manager) ActiveSessions() int64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.sessions))
}

// Authenticate verifies credentials and registers a session. A nil Manager or
// disabled manager accepts credentials for forward compatibility but grants no
// limits/identity.
func (m *Manager) Authenticate(id, token string) (*Session, error) {
	if m == nil || !m.enabled {
		if m != nil {
			m.AuthOK.Add(1)
		}
		return &Session{mgr: m}, nil
	}
	sum := sha256Sum(token)
	a, ok := m.accounts[id]
	if !ok {
		m.AuthFailures.Add(1)
		return nil, ErrUnauthorized
	}
	// Constant-time compare of the fixed-size digest.
	if subtle.ConstantTimeCompare(sum[:], a.hash[:]) != 1 {
		m.AuthFailures.Add(1)
		return nil, ErrUnauthorized
	}
	if a.disabled {
		m.AuthFailures.Add(1)
		return nil, ErrDisabled
	}
	if !a.expires.IsZero() && !m.now().Before(a.expires) {
		m.AuthFailures.Add(1)
		return nil, ErrExpired
	}
	if a.maxSessions > 0 && a.sessions.Add(1) > int64(a.maxSessions) {
		a.sessions.Add(-1)
		m.AuthFailures.Add(1)
		return nil, ErrSessionLimit
	} else if a.maxSessions == 0 {
		a.sessions.Add(1)
	}
	s := &Session{mgr: m, acct: a}
	if a.bandwidth > 0 {
		s.bucket = newBucket(a.bandwidth, m.now)
	}
	m.mu.Lock()
	m.sessions[s] = struct{}{}
	m.mu.Unlock()
	m.AuthOK.Add(1)
	return s, nil
}

// AccountID returns the authenticated account id ("anonymous" if unauthenticated).
func (s *Session) AccountID() string {
	if s == nil || s.acct == nil {
		return "anonymous"
	}
	return s.acct.id
}

// Authenticated reports whether the session carries a configured account.
func (s *Session) Authenticated() bool { return s != nil && s.acct != nil }

// ExitAllowed reports whether the account may use exit tag. Unauthenticated or
// unrestricted accounts allow everything.
func (s *Session) ExitAllowed(tag string) bool {
	if s == nil || s.acct == nil || s.acct.allowed == nil {
		return true
	}
	_, ok := s.acct.allowed[tag]
	return ok
}

// AllowedExits returns the configured allow-list (nil = all allowed).
func (s *Session) AllowedExits() map[string]struct{} {
	if s == nil || s.acct == nil {
		return nil
	}
	return s.acct.allowed
}

// CheckLive re-validates lifecycle state (expiry/disabled).
func (m *Manager) CheckLive(s *Session) error {
	if s == nil || s.acct == nil {
		return nil
	}
	if s.acct.disabled {
		return ErrDisabled
	}
	if !s.acct.expires.IsZero() && !m.now().Before(s.acct.expires) {
		return ErrExpired
	}
	return nil
}

// AcquireStream reserves one concurrent stream slot for the session, also
// enforcing the caller-provided global cap through globalAdd/release callbacks.
// On failure it returns a status reason error and increments Rejected.
func (m *Manager) AcquireStream(s *Session, globalCap int64, addGlobal func() int64, subGlobal func()) (func(), error) {
	reject := func(err error) (func(), error) {
		if m != nil {
			m.Rejected.Add(1)
		}
		return nil, err
	}
	var acctRelease func()
	if s != nil && s.acct != nil {
		if err := m.CheckLive(s); err != nil {
			return reject(err)
		}
		if s.acct.maxStreams > 0 {
			if s.acct.streams.Add(1) > int64(s.acct.maxStreams) {
				s.acct.streams.Add(-1)
				return reject(ErrStreamLimit)
			}
			acctRelease = func() { s.acct.streams.Add(-1) }
		}
	}
	var globalRelease func()
	if globalCap > 0 {
		if addGlobal() > globalCap {
			subGlobal()
			if acctRelease != nil {
				acctRelease()
			}
			return reject(ErrStreamLimit)
		}
		globalRelease = subGlobal
	}
	return func() {
		if globalRelease != nil {
			globalRelease()
		}
		if acctRelease != nil {
			acctRelease()
		}
	}, nil
}

// WaitBytes blocks until the account bandwidth bucket allows n bytes. Sessions
// without a bandwidth limit return immediately. Context cancellation aborts.
func (s *Session) WaitBytes(ctx context.Context, n int) error {
	if s == nil || s.bucket == nil {
		return nil
	}
	limited, err := s.bucket.wait(ctx, n)
	if limited && s.mgr != nil {
		s.mgr.LimitedBytes.Add(1)
	}
	return err
}

// RegisterCloser associates the underlying connection so lifecycle sweeps can
// terminate active sessions on expiry or disable.
func (m *Manager) RegisterCloser(s *Session, c io.Closer) {
	if m == nil || s == nil || !s.Authenticated() {
		return
	}
	s.mu.Lock()
	s.closer = c
	s.mu.Unlock()
}

// Close releases the session registration and decrements account counters.
func (m *Manager) Close(s *Session) {
	if m == nil || s == nil || !s.Authenticated() {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.closer = nil
	s.mu.Unlock()
	m.mu.Lock()
	delete(m.sessions, s)
	m.mu.Unlock()
	if s.acct != nil {
		s.acct.sessions.Add(-1)
	}
}

// Sweep closes active sessions whose account is expired or disabled. It is
// called periodically by the server and directly in tests.
func (m *Manager) Sweep() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	list := make([]*Session, 0, len(m.sessions))
	for s := range m.sessions {
		list = append(list, s)
	}
	m.mu.Unlock()
	closed := 0
	for _, s := range list {
		reason := m.CheckLive(s)
		if reason == nil {
			continue
		}
		s.mu.Lock()
		c := s.closer
		s.mu.Unlock()
		if c != nil {
			_ = c.Close()
		}
		m.Close(s)
		closed++
	}
	return closed
}

type bucket struct {
	rate   float64 // bytes/sec
	mu     sync.Mutex
	tokens float64
	last   time.Time
	burst  float64
}

func newBucket(bytesPerSec int, now func() time.Time) *bucket {
	b := &bucket{rate: float64(bytesPerSec), tokens: float64(bytesPerSec), burst: float64(bytesPerSec), last: now()}
	if b.burst < 1500 {
		b.burst = 1500
		b.tokens = 1500
	}
	return b
}

func (b *bucket) wait(ctx context.Context, n int) (bool, error) {
	if n <= 0 {
		return false, nil
	}
	limited := false
	remaining := n
	for remaining > 0 {
		charge := float64(remaining)
		if charge > b.burst {
			charge = b.burst
		}
		for {
			b.mu.Lock()
			now := time.Now()
			elapsed := now.Sub(b.last).Seconds()
			if elapsed > 0 {
				b.tokens += elapsed * b.rate
				if b.tokens > b.burst {
					b.tokens = b.burst
				}
				b.last = now
			}
			if b.tokens >= charge {
				b.tokens -= charge
				b.mu.Unlock()
				break
			}
			need := (charge - b.tokens) / b.rate
			b.mu.Unlock()
			limited = true
			if need < 0.001 {
				need = 0.001
			}
			if need > 0.25 {
				need = 0.25
			}
			t := time.NewTimer(time.Duration(need * float64(time.Second)))
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				return limited, ctx.Err()
			}
		}
		remaining -= int(charge)
	}
	return limited, nil
}

func sha256Sum(token string) [32]byte {
	return sha256.Sum256([]byte(token))
}
