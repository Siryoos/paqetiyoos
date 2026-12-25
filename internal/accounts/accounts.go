// Package accounts implements server-side account authentication, lifecycle
// checks, usage accounting and per-account limits (sessions, streams,
// bandwidth, traffic quota, exit allow-lists). Accounts come either from the
// static accounts.list or, with accounts.state_dir, from the node control API
// (runtime.go), in which case they and their counters are persisted (store.go).
package accounts

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/conf"
	"paqet/internal/flog"
)

var (
	ErrUnauthorized = errors.New("account authentication failed")
	ErrDisabled     = errors.New("account disabled")
	ErrExpired      = errors.New("account expired")
	ErrQuota        = errors.New("account traffic quota exceeded")
	ErrStreamLimit  = errors.New("account stream limit reached")
	ErrSessionLimit = errors.New("account session limit reached")
	ErrExitDenied   = errors.New("exit not allowed for account")
	// ErrLease means the controller has not renewed the account in time. It is
	// transient: the client asks again and is served once the lease is renewed.
	ErrLease = errors.New("account lease has run out")
)

const (
	sweepInterval = 2 * time.Second
	flushInterval = 5 * time.Second
)

// policy is the immutable desired state of an account.
type policy struct {
	Spec
	deleted bool
	hashes  [][sha256.Size]byte
	allowed map[string]struct{} // nil = every exit
}

// account is the live side of an account. There is exactly one per id for the
// life of the process, also across delete and re-create, so bytes counted by a
// stream that is still closing are never lost.
type account struct {
	id       string
	policy   atomic.Pointer[policy]
	bucket   bucket
	up, down atomic.Uint64
	streams  atomic.Int64

	// Guarded by Manager.mu.
	sessions int
	lastSeen time.Time
}

func newAccount(id string) *account { return &account{id: id} }

func (a *account) setPolicy(p *policy) {
	a.policy.Store(p)
	a.bucket.setRate(float64(p.BandwidthKbps) * 1000 / 8)
}

// check reports why the account may not be used at now, or nil.
func (a *account) check(now time.Time) error {
	p := a.policy.Load()
	switch {
	case p.deleted:
		return ErrUnauthorized
	case p.Disabled:
		return ErrDisabled
	case p.ExpiresAt != nil && !now.Before(*p.ExpiresAt):
		return ErrExpired
	case p.LeaseUntil != nil && !now.Before(*p.LeaseUntil):
		return ErrLease
	case p.overQuota(a.up.Load(), a.down.Load()):
		return ErrQuota
	}
	return nil
}

func (p *policy) overQuota(up, down uint64) bool {
	return p.QuotaTotalBytes != nil && up+down >= *p.QuotaTotalBytes
}

// match returns the configured token hash equal to sum.
func (p *policy) match(sum [sha256.Size]byte) bool {
	ok := 0
	for i := range p.hashes {
		ok |= subtle.ConstantTimeCompare(sum[:], p.hashes[i][:])
	}
	return ok == 1
}

// Session is an authenticated transport session bound to one account. It is
// safe for concurrent use by the stream goroutines of a single connection.
type Session struct {
	mgr    *Manager
	acct   *account
	hash   [sha256.Size]byte // token hash it authenticated with
	closer io.Closer
	seq    uint64 // registration order
	// claimed marks a session that a new one is waiting to replace. Guarded by Manager.mu.
	claimed bool
}

// Manager owns the accounts. All methods are safe for concurrent use, and the
// read-only ones also work on a nil Manager.
type Manager struct {
	enabled bool
	require bool
	now     func() time.Time

	AuthOK          atomic.Int64
	AuthFailures    atomic.Int64
	Rejected        atomic.Int64
	QuotaRejections atomic.Int64
	LimitedBytes    atomic.Int64
	UpBytes         atomic.Int64
	DownBytes       atomic.Int64
	FlushFailures   atomic.Int64
	Replaced        atomic.Int64

	mu       sync.Mutex
	accounts map[string]*account
	sessions map[*Session]struct{}
	seq      uint64 // of the newest session

	// storeMu serialises state changes and writes, so the file always holds the
	// newest snapshot. It is taken before mu. store is nil for static accounts.
	storeMu sync.Mutex
	store   *store
}

// New builds a Manager from validated configuration. With a state directory it
// loads and locks the persisted state; Close releases it.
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
		p := &policy{
			Spec: Spec{
				TokenSHA256: []string{hex.EncodeToString(c.Hash[:])},
				Disabled:    c.Disabled, MaxSessions: c.MaxSessions, MaxStreams: c.MaxStreams,
				BandwidthKbps: c.BandwidthKbps, AllowedExits: c.AllowedExits,
			},
			hashes:  [][sha256.Size]byte{c.Hash},
			allowed: c.Allowed,
		}
		if !c.Expiry.IsZero() {
			p.ExpiresAt = &c.Expiry
		}
		a := newAccount(c.ID)
		a.setPolicy(p)
		m.accounts[c.ID] = a
	}
	if cfg.Enabled && cfg.StateDir != "" {
		if err := m.openStore(cfg.StateDir); err != nil {
			return nil, fmt.Errorf("accounts state: %w", err)
		}
	}
	return m, nil
}

// Enabled reports whether accounts mode is active.
func (m *Manager) Enabled() bool { return m != nil && m.enabled }

// Require reports whether unauthenticated proxy streams are refused.
func (m *Manager) Require() bool { return m != nil && m.enabled && m.require }

// Configured returns the number of accounts that are not deleted.
func (m *Manager) Configured() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, a := range m.accounts {
		if !a.policy.Load().deleted {
			n++
		}
	}
	return n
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

// verify returns the account that id and token identify. Every failure looks
// the same, so a caller without the token cannot learn whether an id exists.
func (m *Manager) verify(id string, sum [sha256.Size]byte) (*account, error) {
	a := m.accounts[id]
	if a == nil || !a.policy.Load().match(sum) {
		return nil, ErrUnauthorized
	}
	return a, nil
}

// Verify checks credentials without creating a session.
func (m *Manager) Verify(id, token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, err := m.verify(id, sha256.Sum256([]byte(token)))
	return err
}

// silencer is implemented by transport connections that know for how long
// nothing has arrived from the peer, and whether that is long enough to give
// the session's place to a new one.
type silencer interface {
	Silence() (d time.Duration, replaceable bool)
}

// takeSilent unregisters and returns the n sessions of a that have been silent
// longest. It takes none unless n of them are replaceable. The caller holds mu
// and passes the result to closeSessions after unlocking.
func (m *Manager) takeSilent(a *account, n int) []*Session {
	type candidate struct {
		s *Session
		d time.Duration
	}
	var list []candidate
	for s := range m.sessions {
		if c, ok := s.closer.(silencer); ok && s.acct == a {
			if d, replaceable := c.Silence(); replaceable {
				list = append(list, candidate{s, d})
			}
		}
	}
	if len(list) < n {
		return nil
	}
	slices.SortFunc(list, func(x, y candidate) int { return cmp.Compare(y.d, x.d) })
	out := make([]*Session, n)
	for i := range out {
		out[i] = list[i].s
		m.release(out[i])
	}
	return out
}

// At the session limit a new session may wait for an old one of the same
// account to prove that its peer is gone. A live peer sends a keepalive every
// few seconds, so it is heard from while the new one waits, which refuses the
// new one; a peer that stays silent for confirmSilence is replaced. The old
// session keeps its slot until then, so the limit is never exceeded.
var (
	confirmSilence = 5 * time.Second
	confirmPoll    = 200 * time.Millisecond
)

// claim marks and returns the unclaimed session of a that has been silent
// longest among those not in live.
func (m *Manager) claim(a *account, live map[*Session]bool) *Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	var best *Session
	var longest time.Duration = -1
	for s := range m.sessions {
		if c, ok := s.closer.(silencer); ok && s.acct == a && !s.claimed && !live[s] {
			if d, _ := c.Silence(); d > longest {
				best, longest = s, d
			}
		}
	}
	if best != nil {
		best.claimed = true
	}
	return best
}

// awaitSlot retries an authentication that met the session limit, for as long
// as there is an old session that may turn out to be gone. Every waiter claims
// a different one, so there are never more waiters than sessions.
func (m *Manager) awaitSlot(id, token string, closer io.Closer) (*Session, []*Session, error) {
	m.mu.Lock()
	a, err := m.verify(id, sha256.Sum256([]byte(token)))
	m.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	live := map[*Session]bool{}
	var old *Session
	unclaim := func() {
		if old != nil {
			m.mu.Lock()
			old.claimed = false
			m.mu.Unlock()
		}
	}
	defer unclaim()
	start := time.Now()
	// The bound only guards against a peer whose interval is longer.
	for time.Since(start) < 3*confirmSilence {
		if old == nil {
			if old = m.claim(a, live); old == nil {
				break
			}
		}
		time.Sleep(confirmPoll)
		// Everything is checked again: the account may have changed meanwhile.
		s, replaced, err := m.authenticate(id, token, closer, old, time.Since(start))
		switch {
		case errors.Is(err, errHeard):
			live[old] = true
			unclaim()
			old = nil
		case !errors.Is(err, ErrSessionLimit):
			return s, replaced, err
		}
	}
	return nil, nil, ErrSessionLimit
}

// errHeard reports that the session waited for has sent something.
var errHeard = errors.New("session is alive")

// Authenticate verifies credentials and registers a session. closer is the
// transport connection; it is closed when the account stops being usable. At
// the session limit, a session of the same account whose peer is gone is
// replaced; the call may then block for a few seconds.
func (m *Manager) Authenticate(id, token string, closer io.Closer) (*Session, error) {
	s, replaced, err := m.authenticate(id, token, closer, nil, 0)
	if errors.Is(err, ErrSessionLimit) {
		s, replaced, err = m.awaitSlot(id, token, closer)
	}
	if len(replaced) > 0 {
		m.Replaced.Add(int64(len(replaced)))
		closeSessions(replaced)
	}
	switch {
	case err == nil:
		m.AuthOK.Add(1)
	case errors.Is(err, ErrQuota):
		m.QuotaRejections.Add(1)
		fallthrough
	default:
		m.AuthFailures.Add(1)
	}
	return s, err
}

// old, if set, is a session the caller has been waiting for since waited ago.
func (m *Manager) authenticate(id, token string, closer io.Closer, old *Session, waited time.Duration) (s *Session, replaced []*Session, err error) {
	sum := sha256.Sum256([]byte(token))
	// Checking and registering under one lock means a concurrent state change
	// sees either no session or one it can close.
	m.mu.Lock()
	defer m.mu.Unlock()
	a, err := m.verify(id, sum)
	if err != nil {
		return nil, nil, err
	}
	now := m.now()
	if err := a.check(now); err != nil {
		return nil, nil, err
	}
	if limit := a.policy.Load().MaxSessions; limit > 0 && a.sessions >= limit {
		if replaced = m.takeSilent(a, a.sessions-limit+1); replaced == nil {
			if old == nil || a.sessions != limit {
				return nil, nil, ErrSessionLimit
			}
			if _, ok := m.sessions[old]; !ok {
				return nil, nil, errHeard // it left and another took its place
			}
			d, _ := old.closer.(silencer).Silence()
			confirm := confirmSilence
			if c, ok := old.closer.(interface{ ConfirmAfter() time.Duration }); ok {
				confirm = c.ConfirmAfter()
			}
			if d+confirmPoll < waited {
				return nil, nil, errHeard
			}
			if d < confirm {
				return nil, nil, ErrSessionLimit
			}
			m.release(old)
			replaced = []*Session{old}
		}
	}
	a.sessions++
	a.lastSeen = now
	m.seq++
	s = &Session{mgr: m, acct: a, hash: sum, closer: closer, seq: m.seq}
	m.sessions[s] = struct{}{}
	return s, replaced, nil
}

// Release ends the session's registration and frees its slot. It does not
// close the connection and may be called more than once.
func (m *Manager) Release(s *Session) {
	if m == nil || s == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.release(s)
}

func (m *Manager) release(s *Session) {
	if _, ok := m.sessions[s]; !ok {
		return
	}
	delete(m.sessions, s)
	s.acct.sessions--
	s.acct.lastSeen = m.now()
}

// takeInvalid unregisters and returns the sessions that their account's
// current state no longer permits, including those above a lowered session
// limit, limited to one account unless only is nil.
// The caller holds mu and passes the result to closeSessions after unlocking.
func (m *Manager) takeInvalid(only *account) []*Session {
	now := m.now()
	var out []*Session
	for s := range m.sessions {
		if only != nil && s.acct != only {
			continue
		}
		if s.acct.check(now) != nil || !s.acct.policy.Load().match(s.hash) {
			m.release(s)
			out = append(out, s)
		}
	}
	return append(out, m.takeExcess(only)...)
}

// takeExcess unregisters and returns the sessions above the session limit of
// their account. Sessions that are silent long enough to be replaced go first,
// then the newest, so that the peers that were connected first stay whole.
// The caller holds mu.
func (m *Manager) takeExcess(only *account) []*Session {
	type candidate struct {
		s      *Session
		silent time.Duration // 0 unless replaceable
	}
	over := map[*account][]candidate{}
	for s := range m.sessions {
		if only != nil && s.acct != only {
			continue
		}
		if limit := s.acct.policy.Load().MaxSessions; limit <= 0 || s.acct.sessions <= limit {
			continue
		}
		c := candidate{s: s}
		if q, ok := s.closer.(silencer); ok {
			if d, replaceable := q.Silence(); replaceable {
				c.silent = d
			}
		}
		over[s.acct] = append(over[s.acct], c)
	}
	var out []*Session
	for a, list := range over {
		slices.SortFunc(list, func(x, y candidate) int {
			return cmp.Or(cmp.Compare(y.silent, x.silent), cmp.Compare(y.s.seq, x.s.seq))
		})
		for _, c := range list[:a.sessions-a.policy.Load().MaxSessions] {
			m.release(c.s)
			out = append(out, c.s)
		}
	}
	return out
}

func closeSessions(list []*Session) {
	var wg sync.WaitGroup
	for _, s := range list {
		if s.closer != nil {
			wg.Go(func() { _ = s.closer.Close() })
		}
	}
	wg.Wait()
}

// Sweep closes the sessions of accounts that have become disabled, expired or
// over quota, and those above a session limit, and returns their number.
func (m *Manager) Sweep() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	list := m.takeInvalid(nil)
	m.mu.Unlock()
	closeSessions(list)
	return len(list)
}

// Run sweeps sessions and flushes usage counters until ctx is done.
func (m *Manager) Run(ctx context.Context) {
	sweep, flush := time.NewTicker(sweepInterval), time.NewTicker(flushInterval)
	defer sweep.Stop()
	defer flush.Stop()
	for {
		select {
		case <-sweep.C:
			if n := m.Sweep(); n > 0 {
				flog.Infof("accounts: closed %d session(s) of disabled, expired, over-quota or over-limit accounts", n)
			}
		case <-flush.C:
			if err := m.Flush(); err != nil {
				flog.Errorf("accounts: usage counters not saved: %v", err)
			}
		case <-ctx.Done():
			return
		}
	}
}

// AccountID returns the authenticated account id ("anonymous" if unauthenticated).
func (s *Session) AccountID() string {
	if s == nil {
		return "anonymous"
	}
	return s.acct.id
}

// Restricted reports whether the account may use only some exits.
func (s *Session) Restricted() bool {
	return s != nil && s.acct.policy.Load().allowed != nil
}

// ExitAllowed reports whether the account may use exit tag. Unauthenticated or
// unrestricted accounts allow everything.
func (s *Session) ExitAllowed(tag string) bool {
	if s == nil {
		return true
	}
	allowed := s.acct.policy.Load().allowed
	if allowed == nil {
		return true
	}
	_, ok := allowed[tag]
	return ok
}

// AcquireStream reserves a stream slot of the session's account. The caller
// must call release once when the stream has ended.
func (m *Manager) AcquireStream(s *Session) (release func(), err error) {
	if s == nil {
		return func() {}, nil
	}
	a := s.acct
	if err := a.check(m.now()); err != nil {
		if errors.Is(err, ErrQuota) {
			m.QuotaRejections.Add(1)
		}
		m.Rejected.Add(1)
		return nil, err
	}
	n := a.streams.Add(1)
	if limit := a.policy.Load().MaxStreams; limit > 0 && n > int64(limit) {
		a.streams.Add(-1)
		m.Rejected.Add(1)
		return nil, ErrStreamLimit
	}
	return func() { a.streams.Add(-1) }, nil
}

// Allowance is what an account may know about itself.
type Allowance struct {
	Up   uint64 `json:"up"` // since this node started counting, not per billing period
	Down uint64 `json:"down"`
	// RemainingBytes is nil without a quota.
	RemainingBytes *uint64    `json:"remaining_bytes"`
	ExpiresAt      *time.Time `json:"expires_at"`
}

// Allowance returns the current usage and limits of the session's account.
func (s *Session) Allowance() Allowance {
	p := s.acct.policy.Load()
	al := Allowance{Up: s.acct.up.Load(), Down: s.acct.down.Load(), ExpiresAt: p.ExpiresAt}
	if p.QuotaTotalBytes != nil {
		var left uint64
		if used := al.Up + al.Down; used < *p.QuotaTotalBytes {
			left = *p.QuotaTotalBytes - used
		}
		al.RemainingBytes = &left
	}
	return al
}

// CheckQuota returns ErrQuota once the account has used up its allowance.
func (s *Session) CheckQuota() error {
	a := s.acct
	if a.policy.Load().overQuota(a.up.Load(), a.down.Load()) {
		return ErrQuota
	}
	return nil
}

// AddUp counts payload bytes read from the client.
func (s *Session) AddUp(n int) {
	s.acct.up.Add(uint64(n))
	s.mgr.UpBytes.Add(int64(n))
}

// AddDown counts payload bytes written to the client.
func (s *Session) AddDown(n int) {
	s.acct.down.Add(uint64(n))
	s.mgr.DownBytes.Add(int64(n))
}

// WaitBytes blocks until the account's bandwidth limit, which all its sessions
// share, allows n more bytes. Cancelling ctx aborts the wait.
func (s *Session) WaitBytes(ctx context.Context, n int) error {
	limited, err := s.acct.bucket.wait(ctx, n)
	if limited {
		s.mgr.LimitedBytes.Add(1)
	}
	return err
}
