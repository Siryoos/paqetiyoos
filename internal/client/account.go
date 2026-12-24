package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"paqet/internal/flog"
	"paqet/internal/protocol"
)

var (
	accountPoll      = 15 * time.Second // between two answers
	accountPollFirst = 2 * time.Second  // until the first answer
	accountTimeout   = 10 * time.Second
)

// AccountStatus is the server's view of the account, for display.
type AccountStatus struct {
	// Source tells how much the values are worth: "server" for the current
	// session, "last_known" while there is none, "profile" if only the expiry
	// written at import is known, "none" if nothing is.
	Source string `json:"source"`
	// Supported is false if the connected server does not report accounts.
	Supported bool `json:"supported"`
	// Up and Down count since the node started counting, not per billing period.
	Up             uint64     `json:"up"`
	Down           uint64     `json:"down"`
	RemainingBytes *uint64    `json:"remaining_bytes"` // null: no quota, or unknown (see source)
	ExpiresAt      *time.Time `json:"expires_at"`
	AsOf           *time.Time `json:"as_of"`
}

type accountDoc struct {
	Up             uint64     `json:"up"`
	Down           uint64     `json:"down"`
	RemainingBytes *uint64    `json:"remaining_bytes"`
	ExpiresAt      *time.Time `json:"expires_at"`
}

type accountInfo struct {
	mu          sync.Mutex
	doc         *accountDoc
	at          time.Time
	unsupported bool
}

var errNoAccountInfo = errors.New("the server does not report account usage")

// queryAccount asks the server about the account of this client.
func (c *Client) queryAccount(ctx context.Context) (*accountDoc, error) {
	ctx, cancel := context.WithTimeout(ctx, accountTimeout)
	defer cancel()
	strm, err := c.newStrm(ctx)
	if err != nil {
		return nil, err
	}
	defer strm.Close()
	defer context.AfterFunc(ctx, func() { strm.Close() })()
	if err := (&protocol.Proto{Type: protocol.PACCT}).Write(strm); err != nil {
		return nil, err
	}
	var r protocol.Proto
	if err := r.Read(strm); err != nil {
		if errors.Is(err, io.EOF) && ctx.Err() == nil && c.Ready() {
			return nil, errNoAccountInfo // closed without an answer, on a live session
		}
		return nil, fmt.Errorf("account state: %w", err)
	}
	if r.Type != protocol.PACCTL {
		return nil, errors.New("account state: unexpected reply")
	}
	var d accountDoc
	if err := json.Unmarshal(r.Body, &d); err != nil {
		return nil, errors.New("account state: invalid reply")
	}
	return &d, nil
}

// pollAccount keeps the account state fresh while a session is up. A server
// that does not know the request is asked once per session, not again and again.
func (c *Client) pollAccount() {
	unsupportedAt := int64(-1)
	for wait := time.Duration(0); sleep(c.root, wait); {
		wait = accountPollFirst
		if !c.Ready() {
			continue
		}
		session := c.recoveries()
		if session == unsupportedAt {
			continue
		}
		d, err := c.queryAccount(c.root)
		c.info.mu.Lock()
		switch {
		case err == nil:
			c.info.doc, c.info.at, c.info.unsupported = d, time.Now(), false
			wait = accountPoll
		case errors.Is(err, errNoAccountInfo):
			c.info.unsupported = true
			unsupportedAt = session
		}
		c.info.mu.Unlock()
		if err != nil {
			flog.Debugf("%v", err)
		}
	}
}

func (c *Client) recoveries() (n int64) {
	for _, s := range c.pool.slots {
		n += s.Recoveries.Load()
	}
	return n
}

func (c *Client) accountStatus() *AccountStatus {
	if c.cfg.Account.ID == "" {
		return nil
	}
	c.info.mu.Lock()
	defer c.info.mu.Unlock()
	st := &AccountStatus{Source: "none", Supported: !c.info.unsupported}
	if d := c.info.doc; d != nil {
		at := c.info.at
		st.Source, st.AsOf = "last_known", &at
		if c.Ready() && st.Supported {
			st.Source = "server"
		}
		st.Up, st.Down, st.RemainingBytes, st.ExpiresAt = d.Up, d.Down, d.RemainingBytes, d.ExpiresAt
		return st
	}
	if t, err := time.Parse(time.RFC3339, c.cfg.Account.ExpiresAt); err == nil {
		st.Source, st.ExpiresAt = "profile", &t
	}
	return st
}
