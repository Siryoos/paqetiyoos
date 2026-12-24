package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

// ExitInfo is one server-authorized exit as advertised by PEXITL.
type ExitInfo struct {
	Tag     string `json:"tag"`
	Label   string `json:"label"`
	Country string `json:"country"`
	Kind    string `json:"kind"`
}

// exitState is the per-client (per-session) exit choice. It lives only in
// this process: selecting an exit changes nothing on the server.
type exitState struct {
	cur     atomic.Value // string
	mu      sync.Mutex
	open    map[*exitStrm]struct{}
	started time.Time

	opened  atomic.Int64
	failed  atomic.Int64
	changes atomic.Int64
}

type exitStrm struct {
	tnet.Strm
	c *Client
}

func (e *exitStrm) Close() error {
	e.c.ex.mu.Lock()
	delete(e.c.ex.open, e)
	e.c.ex.mu.Unlock()
	return e.Strm.Close()
}

func (c *Client) initExit() {
	c.ex.open = map[*exitStrm]struct{}{}
	c.ex.started = time.Now()
	c.ex.cur.Store(c.cfg.Exit)
}

// Exit returns the exit tag used for NEW streams ("" = server default).
func (c *Client) Exit() string { s, _ := c.ex.cur.Load().(string); return s }

// SetExit switches the exit for streams opened from now on. Streams already
// open keep the exit they were opened with unless reset is true, in which
// case they are closed (applications reconnect over the new exit).
func (c *Client) SetExit(ctx context.Context, tag string, reset bool) (closed int, err error) {
	if tag != "" {
		exits, err := c.ListExits(ctx)
		if err != nil {
			return 0, fmt.Errorf("cannot verify exit list: %w", err)
		}
		ok := false
		for _, e := range exits {
			if e.Tag == tag {
				ok = true
			}
		}
		if !ok {
			return 0, fmt.Errorf("exit %q is not authorized for this client", tag)
		}
	}
	if c.Exit() != tag {
		c.ex.changes.Add(1)
	}
	c.ex.cur.Store(tag)
	if reset {
		closed = c.ResetStreams()
	}
	return closed, nil
}

// ResetStreams closes every open exit-tagged stream and returns the count.
func (c *Client) ResetStreams() int {
	c.ex.mu.Lock()
	list := make([]*exitStrm, 0, len(c.ex.open))
	for s := range c.ex.open {
		list = append(list, s)
	}
	c.ex.mu.Unlock()
	for _, s := range list {
		s.Close()
	}
	return len(list)
}

// ListExits asks the server which exits this client may use.
func (c *Client) ListExits(ctx context.Context) ([]ExitInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	strm, err := c.newStrm(ctx)
	if err != nil {
		return nil, err
	}
	defer strm.Close()
	stop := context.AfterFunc(ctx, func() { strm.Close() })
	defer stop()
	req := protocol.Proto{Type: protocol.PEXITS}
	if err := req.Write(strm); err != nil {
		return nil, err
	}
	strm.SetReadDeadline(time.Now().Add(8 * time.Second))
	var r protocol.Proto
	if err := r.Read(strm); err != nil {
		return nil, fmt.Errorf("exit list: %w", err)
	}
	if r.Type != protocol.PEXITL {
		return nil, errors.New("exit list: unexpected reply")
	}
	var doc struct {
		Exits []ExitInfo `json:"exits"`
	}
	if err := json.Unmarshal(r.Body, &doc); err != nil {
		return nil, err
	}
	return doc.Exits, nil
}

// SessionStatus is one transport session in a Status snapshot.
type SessionStatus struct {
	ID      int     `json:"id"`
	State   string  `json:"state"`
	RTTms   float64 `json:"rtt_ms"`
	Streams int32   `json:"streams"`
	Recov   int64   `json:"recoveries"`
	Killed  int64   `json:"streams_killed"`
}

// Status is a point-in-time view for the local control API.
type Status struct {
	Exit        string          `json:"exit"`
	UptimeS     float64         `json:"uptime_s"`
	Sessions    []SessionStatus `json:"sessions"`
	BytesSent   uint64          `json:"bytes_sent"`
	BytesRecv   uint64          `json:"bytes_recv"`
	Retrans     uint64          `json:"retrans_segs"`
	OutSegs     uint64          `json:"out_segs"`
	StreamsOpen int             `json:"exit_streams_open"`
	Opened      int64           `json:"streams_opened"`
	Failed      int64           `json:"streams_failed"`
	ExitChanges int64           `json:"exit_changes"`
	// AccountRefused is the reason while the server refuses the account.
	AccountRefused string `json:"account_refused,omitempty"`
	// State sums the sessions up: connected, connecting, offline or refused.
	State   string         `json:"state"`
	Account *AccountStatus `json:"account,omitempty"`
}

func (c *Client) Status() Status {
	snmp := kcp.DefaultSnmp.Copy()
	st := Status{
		Exit: c.Exit(), UptimeS: time.Since(c.ex.started).Seconds(),
		BytesSent: snmp.BytesSent, BytesRecv: snmp.BytesReceived,
		Retrans: snmp.RetransSegs, OutSegs: snmp.OutSegs,
		Opened: c.ex.opened.Load(), Failed: c.ex.failed.Load(), ExitChanges: c.ex.changes.Load(),
		AccountRefused: c.accountRefused(),
	}
	c.ex.mu.Lock()
	st.StreamsOpen = len(c.ex.open)
	c.ex.mu.Unlock()
	for _, s := range c.pool.slots {
		st.Sessions = append(st.Sessions, SessionStatus{
			ID: s.id, State: s.St().String(), RTTms: float64(s.rttNs.Load()) / 1e6,
			Streams: s.active.Load(), Recov: s.Recoveries.Load(), Killed: s.StreamsKilled.Load(),
		})
	}
	st.State = c.state()
	st.Account = c.accountStatus()
	return st
}

func (c *Client) state() string {
	switch {
	case c.Ready():
		return "connected"
	case c.accountRefused() != "":
		return "refused"
	case c.uplink != nil && c.uplink.offline():
		return "offline"
	}
	return "connecting"
}
