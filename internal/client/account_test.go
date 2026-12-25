package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"paqet/internal/conf"
	"paqet/internal/profile"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

func change[T any](t *testing.T, v *T, to T) {
	old := *v
	*v = to
	t.Cleanup(func() { *v = old })
}

// infoServer accepts every account and answers PACCT with doc, or like a server
// that does not know it if doc is empty.
type infoServer struct {
	doc   atomic.Value
	asked atomic.Int32
}

func (s *infoServer) client(t *testing.T) *Client {
	cfg := accountCfg(1)
	cfg.Account.ExpiresAt = "2031-01-02T03:04:05Z"
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.pool.slots[0].bye = nil
	c.pool.slots[0].dial = func(context.Context) (tnet.Conn, error) {
		return &sessConn{smuxConn: smuxConn{cli: newAuthConn(t, func(st *smux.Stream) {
			defer st.Close()
			var p protocol.Proto
			if p.Read(st) != nil || p.Type != protocol.PACCT {
				return
			}
			s.asked.Add(1)
			if d, _ := s.doc.Load().(string); d != "" {
				(&protocol.Proto{Type: protocol.PACCTL, Body: []byte(d)}).Write(st)
			}
		}).(*smuxConn).cli}}, nil
	}
	return c
}

func TestAccountStateIsShownAndKept(t *testing.T) {
	fastTimers(t)
	change(t, &accountPoll, 10*time.Millisecond)
	change(t, &accountPollFirst, 10*time.Millisecond)
	s := &infoServer{}
	s.doc.Store(`{"up":1,"down":2,"remaining_bytes":97,"expires_at":"2030-01-01T00:00:00Z"}`)
	c := s.client(t)
	if a := c.Status().Account; a.Source != "profile" || a.ExpiresAt == nil {
		t.Fatalf("before the first connection: %+v", a)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "account state", func() bool { return c.Status().Account.Source == "server" })
	if a := c.Status().Account; a.Up != 1 || a.Down != 2 || *a.RemainingBytes != 97 || a.ExpiresAt.Year() != 2030 || !a.Supported {
		t.Fatalf("%+v", a)
	}
	s.doc.Store(`{"up":50,"down":50,"remaining_bytes":0,"expires_at":null}`)
	eventually(t, "an update", func() bool { return *c.Status().Account.RemainingBytes == 0 })
	c.Close()
	if a := c.Status().Account; a.Source != "last_known" || a.Up != 50 {
		t.Fatalf("after the session: %+v", a)
	}
}

func TestOldServerIsAskedOncePerSession(t *testing.T) {
	fastTimers(t)
	change(t, &accountPoll, 5*time.Millisecond)
	change(t, &accountPollFirst, 5*time.Millisecond)
	s := &infoServer{}
	c := s.client(t)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the answer", func() bool { return !c.Status().Account.Supported })
	time.Sleep(100 * time.Millisecond)
	if n := s.asked.Load(); n != 1 {
		t.Fatalf("asked %d times on one session", n)
	}
	s.doc.Store(`{"up":1,"down":2}`) // upgraded, and restarted
	c.pool.slots[0].getConn().Close()
	eventually(t, "support after the upgrade", func() bool { return c.Status().Account.Source == "server" })
}

func movingClient(t *testing.T) (*Client, *atomic.Pointer[profile.Uplink], *atomic.Int32) {
	fastTimers(t)
	change(t, &uplinkInterval, 5*time.Millisecond)
	var dials atomic.Int32
	c, _ := New(&conf.Conf{Transport: conf.Transport{Conn: 1}})
	t.Cleanup(func() { c.Close() })
	lo, err := net.Interfaces()
	if err != nil || len(lo) == 0 {
		t.Skip("no interface")
	}
	var now atomic.Pointer[profile.Uplink]
	now.Store(&profile.Uplink{Interface: lo[0].Name, Addr: netip.MustParseAddr("192.0.2.1"), RouterMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}})
	c.uplink = &uplink{detect: func() (profile.Uplink, error) {
		if u := now.Load(); u != nil {
			return *u, nil
		}
		return profile.Uplink{}, errors.New("offline")
	}}
	c.pool.slots[0].dial = func(context.Context) (tnet.Conn, error) {
		dials.Add(1)
		var n conf.Network
		if err := c.uplink.apply(&n); err != nil {
			return nil, err
		}
		if n.IPv4.Addr.IP.String() != now.Load().Addr.String() || n.Interface == nil {
			t.Errorf("dialled with the wrong network: %+v", n)
		}
		return &fakeConn{}, nil
	}
	return c, &now, &dials
}

func TestNetworkChangeReplacesTheSession(t *testing.T) {
	c, now, dials := movingClient(t)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := dials.Load(); n != 1 {
		t.Fatalf("%d dials on an unchanged network", n)
	}
	old := c.pool.slots[0].getConn().(*fakeConn)
	u := *now.Load()
	u.Addr = netip.MustParseAddr("198.51.100.1")
	now.Store(&u)
	eventually(t, "a new session", func() bool { return dials.Load() == 2 && c.Ready() })
	if !old.closed.Load() {
		t.Fatal("the old session is still open")
	}
}

// A session that fails on the change dials the new network before the watcher
// looks. The sessions that have not noticed anything must still be replaced, and
// the one that already moved must not be replaced again.
func TestNetworkChangeSeenByAFailedSessionFirst(t *testing.T) {
	c, now, dials := movingClient(t)
	change(t, &uplinkInterval, 200*time.Millisecond)
	defer c.Close() // before the timers are restored
	first := c.pool.slots[0]
	other := &slot{id: 2, ctx: c.root, wake: make(chan struct{}, 1), dial: first.dial, network: c.uplink.generation}
	first.network = c.uplink.generation
	c.pool.slots = append(c.pool.slots, other)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "two sessions", func() bool { return dials.Load() == 2 && first.getConn() != nil && other.getConn() != nil })
	stale := other.getConn().(*fakeConn)
	u := *now.Load()
	u.Addr = netip.MustParseAddr("198.51.100.1")
	now.Store(&u)
	first.fail(first.getConn(), errors.New("send: network is down"))
	eventually(t, "the other session replaced", func() bool { return stale.closed.Load() && c.Ready() && dials.Load() == 4 })
	time.Sleep(450 * time.Millisecond)
	if n := dials.Load(); n != 4 {
		t.Fatalf("%d dials: a session on the new network was replaced again", n)
	}
}

func TestShortNetworkLossKeepsTheSession(t *testing.T) {
	c, now, dials := movingClient(t)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	u := now.Swap(nil)
	eventually(t, "loss noticed", c.uplink.offline)
	now.Store(u)
	eventually(t, "return noticed", func() bool { return !c.uplink.offline() })
	time.Sleep(30 * time.Millisecond)
	if n := dials.Load(); n != 1 || !c.Ready() {
		t.Fatalf("dials=%d ready=%v", n, c.Ready())
	}
}

func TestOfflineAtStartConnectsWhenTheNetworkComesUp(t *testing.T) {
	c, now, _ := movingClient(t)
	defer c.Close()                   // before the timers are restored
	change(t, &backoffMin, time.Hour) // only the monitor can end the wait
	change(t, &backoffMax, time.Hour)
	u := now.Swap(nil)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "offline state", func() bool { return c.Status().State == "offline" })
	now.Store(u)
	eventually(t, "connection", c.Ready)
}

func TestWakeReplacesTheSession(t *testing.T) {
	var skew atomic.Int64
	change(t, &wallNow, func() time.Time { return time.Now().Round(0).Add(time.Duration(skew.Load())) })
	c, _, dials := movingClient(t)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	skew.Store(int64(time.Hour))
	eventually(t, "a new session", func() bool { return dials.Load() == 2 && c.Ready() })
	time.Sleep(30 * time.Millisecond)
	if n := dials.Load(); n != 2 {
		t.Fatalf("%d dials for one sleep", n)
	}
}
