package accounts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"uuid"

	"paqet/internal/conf"
	"paqet/internal/flog"
)

const (
	stateVersion = 1
	stateFile    = "state.json"
	instanceFile = "instance_id"
	lockFile     = "lock"
)

// state is the content of state.json. Tokens appear only as SHA-256 hashes.
type state struct {
	Version    int             `json:"version"`
	InstanceID string          `json:"instance_id"`
	Epoch      string          `json:"epoch"` // one run of counters
	Accounts   []storedAccount `json:"accounts"`
}

type storedAccount struct {
	ID string `json:"id"`
	Spec
	Deleted    bool       `json:"deleted"`
	Up         uint64     `json:"up"`
	Down       uint64     `json:"down"`
	LastSeenAt *time.Time `json:"last_seen_at"`
}

// store keeps the state file. Its methods are called with Manager.storeMu held.
type store struct {
	dir        string
	lock       *os.File
	instanceID string
	epoch      string
	written    []byte // current file content; nil after a failed write
}

// openStore locks dir, loads its state into m and writes it back once, which
// also proves that the directory is writable. A state file that cannot be read
// completely is an error: silently starting from zero would drop accounts and
// reset their usage.
func (m *Manager) openStore(dir string) (err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			lock.Close()
		}
	}()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("%s is in use by another process: %w", dir, err)
	}

	s := &store{dir: dir, lock: lock}
	accounts, err := s.load()
	if err != nil {
		return err
	}
	for _, sa := range accounts {
		p := &policy{Spec: sa.Spec, deleted: true}
		if !sa.Deleted {
			if p, err = newPolicy(sa.Spec); err != nil {
				return fmt.Errorf("%s: account %q: %w", stateFile, sa.ID, err)
			}
		}
		if !conf.ValidAccountID(sa.ID) || m.accounts[sa.ID] != nil {
			return fmt.Errorf("%s: invalid or duplicate account id %q", stateFile, sa.ID)
		}
		a := newAccount(sa.ID)
		a.setPolicy(p)
		a.up.Store(sa.Up)
		a.down.Store(sa.Down)
		if sa.LastSeenAt != nil {
			a.lastSeen = *sa.LastSeenAt
		}
		m.accounts[sa.ID] = a
	}
	m.store = s
	_, err = m.commit("", nil)
	return err
}

// load reads the identity and the accounts from disk. A missing state file
// starts a new epoch, which tells the platform to push every account again.
func (s *store) load() ([]storedAccount, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, instanceFile))
	switch {
	case err == nil:
		id, err := uuid.Parse(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, fmt.Errorf("%s is corrupted: %w", instanceFile, err)
		}
		s.instanceID = id.String()
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}

	var st state
	b, err = os.ReadFile(filepath.Join(s.dir, stateFile))
	switch {
	case err == nil:
		if st, err = decodeState(b); err != nil {
			return nil, fmt.Errorf("%s is corrupted (restore it, or remove it to start a new epoch): %w", stateFile, err)
		}
		if s.instanceID != "" && s.instanceID != st.InstanceID {
			return nil, fmt.Errorf("%s belongs to instance %s, but %s says %s", stateFile, st.InstanceID, instanceFile, s.instanceID)
		}
	case errors.Is(err, fs.ErrNotExist):
		if s.instanceID != "" {
			flog.Warnf("accounts: %s is missing, starting a new epoch without accounts", stateFile)
			st.InstanceID = s.instanceID
		} else {
			st.InstanceID = uuid.New().String()
		}
		st.Epoch = uuid.New().String()
	default:
		return nil, err
	}

	if s.instanceID == "" {
		if err := s.writeFile(instanceFile, []byte(st.InstanceID+"\n")); err != nil {
			return nil, err
		}
	}
	s.instanceID, s.epoch = st.InstanceID, st.Epoch
	return st.Accounts, nil
}

func decodeState(b []byte) (state, error) {
	var st state
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&st); err != nil {
		return st, err
	}
	if _, err := d.Token(); err != io.EOF {
		return st, errors.New("trailing data")
	}
	if st.Version != stateVersion {
		return st, fmt.Errorf("unsupported version %d", st.Version)
	}
	for _, id := range []string{st.InstanceID, st.Epoch} {
		if _, err := uuid.Parse(id); err != nil {
			return st, fmt.Errorf("bad instance_id or epoch: %w", err)
		}
	}
	return st, nil
}

// writeFile replaces name atomically and durably.
func (s *store) writeFile(name string, b []byte) error {
	tmp := filepath.Join(s.dir, name+".tmp")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, name)); err != nil {
		return err
	}
	d, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *store) save(st state) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if s.written != nil && bytes.Equal(b, s.written) {
		return nil
	}
	s.written = nil
	if err := s.writeFile(stateFile, b); err != nil {
		return err
	}
	s.written = b
	return nil
}

// commit makes the current state durable and returns what was written. If next
// is set, the snapshot holds it as the policy of account id, which lets a
// change reach the disk before it takes effect. The caller holds storeMu.
func (m *Manager) commit(id string, next *policy) (state, error) {
	st := state{Version: stateVersion, InstanceID: m.store.instanceID, Epoch: m.store.epoch, Accounts: []storedAccount{}}
	snapshot := func(a *account, p *policy) {
		sa := storedAccount{ID: a.id, Spec: p.Spec, Deleted: p.deleted, Up: a.up.Load(), Down: a.down.Load()}
		if !a.lastSeen.IsZero() {
			t := a.lastSeen.UTC().Truncate(time.Second)
			sa.LastSeenAt = &t
		}
		st.Accounts = append(st.Accounts, sa)
	}
	m.mu.Lock()
	for _, a := range m.accounts {
		if next == nil || a.id != id {
			snapshot(a, a.policy.Load())
		}
	}
	if next != nil {
		a := m.accounts[id]
		if a == nil {
			a = newAccount(id)
		}
		snapshot(a, next)
	}
	m.mu.Unlock()
	slices.SortFunc(st.Accounts, func(a, b storedAccount) int { return strings.Compare(a.ID, b.ID) })

	if err := m.store.save(st); err != nil {
		m.FlushFailures.Add(1)
		return state{}, fmt.Errorf("%w: %w", ErrState, err)
	}
	return st, nil
}

// Flush makes the usage counters durable. It writes only if something changed.
func (m *Manager) Flush() error {
	if m == nil {
		return nil
	}
	m.storeMu.Lock()
	defer m.storeMu.Unlock()
	if m.store == nil {
		return nil
	}
	_, err := m.commit("", nil)
	return err
}

// Close flushes the counters and releases the state directory. The Manager
// must not be used afterwards.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	err := m.Flush()
	m.storeMu.Lock()
	defer m.storeMu.Unlock()
	if m.store != nil {
		m.store.lock.Close()
		m.store = nil
	}
	return err
}
