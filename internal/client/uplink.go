package client

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"paqet/internal/conf"
	"paqet/internal/flog"
	"paqet/internal/profile"
)

var (
	uplinkInterval = 5 * time.Second
	// wakeGap is how much longer than uplinkInterval a round must take before the
	// host is taken to have slept. By then the server has dropped the session,
	// which it does after 12 s of silence.
	wakeGap = 15 * time.Second
	wallNow = func() time.Time { return time.Now().Round(0) } // the monotonic clock may stop during sleep
)

// uplink finds the network that the raw socket has to use now.
type uplink struct {
	detect func() (profile.Uplink, error)

	mu   sync.Mutex
	used profile.Uplink // the newest network seen, by a dial or by the watcher
	gen  uint64         // counts the changes of used
	down error          // why the last lookup failed
}

func newUplink(cfg *conf.Conf) *uplink {
	d := profile.NewDetector()
	return &uplink{detect: func() (profile.Uplink, error) {
		if cfg.Server.Addr == nil {
			return profile.Uplink{}, errors.New("no server address")
		}
		ip, _ := netip.AddrFromSlice(cfg.Server.Addr.IP)
		return d.Detect(ip.Unmap(), "")
	}}
}

func (u *uplink) lookup() (profile.Uplink, error) {
	n, err := u.detect()
	u.mu.Lock()
	u.down = err
	u.mu.Unlock()
	return n, err
}

func (u *uplink) offline() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.down != nil
}

// apply puts the current network into n.
func (u *uplink) apply(n *conf.Network) error {
	now, err := u.lookup()
	if err != nil {
		return err
	}
	ifc, err := net.InterfaceByName(now.Interface)
	if err != nil {
		return err
	}
	n.Interface, n.Interface_, n.GUID = ifc, now.Interface, now.GUID
	n.IPv4.Addr = &net.UDPAddr{IP: now.Addr.AsSlice(), Port: n.Port}
	n.IPv4.Router = now.RouterMAC
	u.observe(now)
	return nil
}

// observe records the network now and returns how often it has changed. A
// session that was dialled before the latest change is on an old network.
func (u *uplink) observe(now profile.Uplink) uint64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	o := u.used
	if o.Interface != "" && (o.Interface != now.Interface || o.GUID != now.GUID || o.Addr != now.Addr || !bytes.Equal(o.RouterMAC, now.RouterMAC)) {
		u.gen++
	}
	u.used = now
	return u.gen
}

func (u *uplink) generation() uint64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.gen
}

// watchUplink replaces the sessions after the host has slept or moved to
// another network, instead of waiting until they are found dead. Losing the
// network closes nothing: if it comes back unchanged the sessions go on.
func (c *Client) watchUplink() {
	last := wallNow()
	// Start may have failed its first dial while the host was offline and the
	// network may return before the first tick; that is still a recovery.
	offline, pending := c.uplink != nil && c.uplink.offline(), ""
	seen := uint64(0) // the network generation that has been acted on
	for sleep(c.root, uplinkInterval) {
		now := wallNow()
		if gap := now.Sub(last); gap > uplinkInterval+wakeGap {
			pending = "the computer was asleep"
		}
		last = now
		if c.uplink != nil {
			n, err := c.uplink.lookup()
			if err != nil {
				if !offline {
					flog.Warnf("network lost: %v", err)
				}
				offline = true
				continue
			}
			// A failed session may have dialled the new network already; the
			// others are still bound to the old one.
			if gen := c.uplink.observe(n); gen != seen {
				seen = gen
				flog.Infof("the network has changed, reconnecting")
				c.replaceStale(gen)
			}
			if offline {
				offline = false
				flog.Infof("network is back")
				c.reconnect("") // whoever is waiting to dial need not wait longer
			}
		}
		if pending != "" {
			flog.Infof("%s, reconnecting", pending)
			c.reconnect(pending)
			pending = ""
		}
	}
}

// replaceStale replaces the sessions that were dialled before network
// generation gen, and lets waiting ones dial at once.
func (c *Client) replaceStale(gen uint64) {
	for _, s := range c.pool.slots {
		if conn := s.getConn(); conn == nil {
			s.retryNow()
		} else if s.netGen.Load() < gen {
			s.fail(conn, errors.New("the network has changed"))
		}
	}
}

// reconnect replaces the live sessions if why is set, and lets waiting ones
// dial at once.
func (c *Client) reconnect(why string) {
	for _, s := range c.pool.slots {
		if conn := s.getConn(); conn != nil {
			if why != "" {
				s.fail(conn, errors.New(why))
			}
			continue
		}
		s.retryNow()
	}
}
