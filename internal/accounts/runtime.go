package accounts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"paqet/internal/conf"
)

var (
	ErrState    = errors.New("account state could not be saved")
	ErrInvalid  = errors.New("invalid account")
	ErrNotFound = errors.New("account not found")
	ErrStale    = errors.New("generation is older than the stored one")
	ErrConflict = errors.New("generation is already in use with a different state")
)

// GenerationError is ErrStale or ErrConflict with the stored generation.
type GenerationError struct {
	Err    error
	Stored int64
}

func (e *GenerationError) Error() string { return e.Err.Error() }
func (e *GenerationError) Unwrap() error { return e.Err }

// Spec is the desired state of a runtime account as pushed by the platform
// (docs/production/NODE-API.md, section 5). Zero limits mean unlimited.
type Spec struct {
	Generation  int64      `json:"generation"`
	TokenSHA256 []string   `json:"token_sha256"`
	Disabled    bool       `json:"disabled"`
	ExpiresAt   *time.Time `json:"expires_at"`
	// LeaseUntil ends service until the controller renews it. It is not the
	// expiry of the account, which clients show to their users.
	LeaseUntil *time.Time `json:"lease_until,omitempty"`
	// QuotaTotalBytes is an absolute ceiling on up+down in this epoch.
	QuotaTotalBytes *uint64  `json:"quota_total_bytes"`
	MaxSessions     int      `json:"max_sessions"`
	MaxStreams      int      `json:"max_streams"`
	BandwidthKbps   int      `json:"bandwidth_kbps"`
	AllowedExits    []string `json:"allowed_exits"`
}

// newPolicy validates sp and brings it into canonical form, so that equal
// states also compare equal.
func newPolicy(sp Spec) (*policy, error) {
	invalid := func(format string, a ...any) (*policy, error) {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
	}
	if sp.Generation < 1 {
		return invalid("generation must be >= 1")
	}
	if n := len(sp.TokenSHA256); n < 1 || n > 2 {
		return invalid("token_sha256 must have 1 or 2 entries")
	}
	if sp.MaxSessions < 0 || sp.MaxStreams < 0 || sp.BandwidthKbps < 0 {
		return invalid("limits must be >= 0")
	}
	p := &policy{Spec: sp}
	p.TokenSHA256 = nil
	for i, h := range sp.TokenSHA256 {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != sha256.Size {
			return invalid("token_sha256[%d] must be 64 hex characters", i)
		}
		p.hashes = append(p.hashes, [sha256.Size]byte(b))
		p.TokenSHA256 = append(p.TokenSHA256, hex.EncodeToString(b))
	}
	slices.Sort(p.TokenSHA256)
	if sp.ExpiresAt != nil {
		t := sp.ExpiresAt.UTC()
		if t.Year() < 1 || t.Year() > 9999 {
			return invalid("expires_at is out of range")
		}
		p.ExpiresAt = &t
	}
	if sp.LeaseUntil != nil {
		t := sp.LeaseUntil.UTC()
		if t.Year() < 1 || t.Year() > 9999 {
			return invalid("lease_until is out of range")
		}
		p.LeaseUntil = &t
	}
	p.AllowedExits = []string{}
	for _, tag := range sp.AllowedExits {
		if !conf.ValidExitTag(tag) {
			return invalid("allowed_exits has an invalid tag")
		}
		if p.allowed == nil {
			p.allowed = map[string]struct{}{}
		}
		p.allowed[tag] = struct{}{}
		p.AllowedExits = append(p.AllowedExits, tag)
	}
	slices.Sort(p.AllowedExits)
	p.AllowedExits = slices.Compact(p.AllowedExits)
	return p, nil
}

func sameSpec(a, b Spec) bool {
	x, errX := json.Marshal(a)
	y, errY := json.Marshal(b)
	return errX == nil && errY == nil && bytes.Equal(x, y)
}

// Doc is the account document returned by the API. It never contains tokens or
// their hashes.
type Doc struct {
	ID              string     `json:"id"`
	Generation      int64      `json:"generation"`
	Disabled        bool       `json:"disabled"`
	ExpiresAt       *time.Time `json:"expires_at"`
	LeaseUntil      *time.Time `json:"lease_until,omitempty"`
	QuotaTotalBytes *uint64    `json:"quota_total_bytes"`
	MaxSessions     int        `json:"max_sessions"`
	MaxStreams      int        `json:"max_streams"`
	BandwidthKbps   int        `json:"bandwidth_kbps"`
	AllowedExits    []string   `json:"allowed_exits"`
	Deleted         bool       `json:"deleted"`
	Status          string     `json:"status"`
	ActiveSessions  int        `json:"active_sessions"`
	OpenStreams     int64      `json:"open_streams"`
	Up              uint64     `json:"up"`
	Down            uint64     `json:"down"`
	LastSeenAt      *time.Time `json:"last_seen_at"`
}

// docs renders persisted accounts. Counters come from the snapshot, so a value
// that is served has always been written first.
func (m *Manager) docs(list []storedAccount) []Doc {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Doc, 0, len(list))
	for _, sa := range list {
		d := Doc{
			ID: sa.ID, Generation: sa.Generation, Disabled: sa.Disabled, ExpiresAt: sa.ExpiresAt, LeaseUntil: sa.LeaseUntil,
			QuotaTotalBytes: sa.QuotaTotalBytes, MaxSessions: sa.MaxSessions, MaxStreams: sa.MaxStreams,
			BandwidthKbps: sa.BandwidthKbps, AllowedExits: sa.AllowedExits, Deleted: sa.Deleted,
			Status: "active", Up: sa.Up, Down: sa.Down, LastSeenAt: sa.LastSeenAt,
		}
		if d.AllowedExits == nil {
			d.AllowedExits = []string{}
		}
		switch {
		case sa.Deleted || sa.Disabled:
			d.Status = "disabled"
		case sa.ExpiresAt != nil && !now.Before(*sa.ExpiresAt):
			d.Status = "expired"
		case sa.LeaseUntil != nil && !now.Before(*sa.LeaseUntil):
			d.Status = "lease_expired"
		case (&policy{Spec: sa.Spec}).overQuota(sa.Up, sa.Down):
			d.Status = "quota_exceeded"
		}
		if a := m.accounts[sa.ID]; a != nil {
			d.ActiveSessions, d.OpenStreams = a.sessions, a.streams.Load()
			if a.sessions > 0 {
				t := now.UTC().Truncate(time.Second)
				d.LastSeenAt = &t
			}
		}
		out = append(out, d)
	}
	return out
}

func (m *Manager) doc(st state, id string) (Doc, error) {
	i := slices.IndexFunc(st.Accounts, func(a storedAccount) bool { return a.ID == id })
	if i < 0 {
		return Doc{}, ErrNotFound
	}
	return m.docs(st.Accounts[i : i+1])[0], nil
}

// Put applies the full desired state of an account. It returns after the state
// is durable and every session it no longer permits has been closed.
func (m *Manager) Put(id string, sp Spec) (d Doc, created bool, err error) {
	if !conf.ValidAccountID(id) {
		return Doc{}, false, fmt.Errorf("%w: bad id", ErrInvalid)
	}
	next, err := newPolicy(sp)
	if err != nil {
		return Doc{}, false, err
	}
	m.storeMu.Lock()
	defer m.storeMu.Unlock()
	if cur := m.current(id); cur != nil {
		switch {
		case next.Generation < cur.Generation:
			return Doc{}, false, &GenerationError{ErrStale, cur.Generation}
		case next.Generation == cur.Generation:
			if cur.deleted || !sameSpec(cur.Spec, next.Spec) {
				return Doc{}, false, &GenerationError{ErrConflict, cur.Generation}
			}
			d, err := m.apply(id, nil)
			return d, false, err
		}
		created = cur.deleted
	} else {
		created = true
	}
	d, err = m.apply(id, next)
	return d, created, err
}

// Delete ends an account and keeps its counters as a tombstone. The tombstone
// also records the generation, so a delayed older Put cannot revive the id.
func (m *Manager) Delete(id string, generation int64) (Doc, error) {
	if !conf.ValidAccountID(id) || generation < 1 {
		return Doc{}, fmt.Errorf("%w: bad id or generation", ErrInvalid)
	}
	m.storeMu.Lock()
	defer m.storeMu.Unlock()
	if cur := m.current(id); cur != nil {
		switch {
		case cur.deleted && generation <= cur.Generation:
			return m.apply(id, nil) // already absent
		case generation < cur.Generation:
			return Doc{}, &GenerationError{ErrStale, cur.Generation}
		case generation == cur.Generation:
			return Doc{}, &GenerationError{ErrConflict, cur.Generation}
		}
	}
	return m.apply(id, &policy{Spec: Spec{Generation: generation}, deleted: true})
}

func (m *Manager) current(id string) *policy {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a := m.accounts[id]; a != nil {
		return a.policy.Load()
	}
	return nil
}

// apply persists next (nil = no change), puts it into effect, closes the
// sessions it invalidates and returns the document. The caller holds storeMu.
func (m *Manager) apply(id string, next *policy) (Doc, error) {
	if m.store == nil {
		return Doc{}, ErrState
	}
	st, err := m.commit(id, next)
	if err != nil {
		return Doc{}, err
	}
	m.mu.Lock()
	a := m.accounts[id]
	if a == nil {
		a = newAccount(id)
	}
	if next != nil {
		a.setPolicy(next)
	}
	m.accounts[id] = a
	invalid := m.takeInvalid(a)
	m.mu.Unlock()
	closeSessions(invalid)
	return m.doc(st, id)
}

// persisted returns the state after making it durable.
func (m *Manager) persisted() (state, error) {
	m.storeMu.Lock()
	defer m.storeMu.Unlock()
	if m.store == nil {
		return state{}, ErrState
	}
	return m.commit("", nil)
}

// Get returns one account document, tombstones included.
func (m *Manager) Get(id string) (Doc, error) {
	st, err := m.persisted()
	if err != nil {
		return Doc{}, err
	}
	return m.doc(st, id)
}

// List returns every account document, tombstones included.
func (m *Manager) List() ([]Doc, error) {
	st, err := m.persisted()
	if err != nil {
		return nil, err
	}
	return m.docs(st.Accounts), nil
}

// Usage is the cumulative traffic of all accounts in one epoch.
type Usage struct {
	InstanceID string         `json:"instance_id"`
	Epoch      string         `json:"epoch"`
	TakenAt    time.Time      `json:"taken_at"`
	Accounts   []AccountUsage `json:"accounts"`
}

type AccountUsage struct {
	ID      string `json:"id"`
	Up      uint64 `json:"up"`
	Down    uint64 `json:"down"`
	Deleted bool   `json:"deleted"`
}

func (m *Manager) Usage() (Usage, error) {
	taken := m.now().UTC()
	st, err := m.persisted()
	if err != nil {
		return Usage{}, err
	}
	u := Usage{InstanceID: st.InstanceID, Epoch: st.Epoch, TakenAt: taken, Accounts: make([]AccountUsage, 0, len(st.Accounts))}
	for _, a := range st.Accounts {
		u.Accounts = append(u.Accounts, AccountUsage{ID: a.ID, Up: a.Up, Down: a.Down, Deleted: a.Deleted})
	}
	return u, nil
}

// Identity returns the instance id and the epoch of the state directory.
func (m *Manager) Identity() (instanceID, epoch string) {
	m.storeMu.Lock()
	defer m.storeMu.Unlock()
	if m.store == nil {
		return "", ""
	}
	return m.store.instanceID, m.store.epoch
}
