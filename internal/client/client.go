package client

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"paqet/internal/conf"
	"paqet/internal/flog"
	"paqet/internal/metrics"
	"paqet/internal/tnet"
)

type Client struct {
	cfg     *conf.Conf
	pool    *pool
	udpPool *udpPool
	ex      exitState
	account refusalState
	info    accountInfo
	uplink  *uplink // nil unless network.auto_detect is set

	root      context.Context // cancelled by Close
	cancel    context.CancelFunc
	started   atomic.Bool
	closeOnce sync.Once
	bgMu      sync.Mutex // orders bg.Add against Close
	bg        sync.WaitGroup
}

// New prepares the client. The session slots exist from here on, so Ready and
// Status may be called concurrently with Start.
func New(cfg *conf.Conf) (*Client, error) {
	c := &Client{cfg: cfg, pool: &pool{}, udpPool: newUDPPool()}
	c.root, c.cancel = context.WithCancel(context.Background())
	if cfg.Network.AutoDetect {
		c.uplink = newUplink(cfg)
	}
	tc := &timedConn{cfg: cfg, uplink: c.uplink}
	for i := range cfg.Transport.Conn {
		s := &slot{id: i + 1, ctx: c.root, account: &c.account, wake: make(chan struct{}, 1), dial: tc.createConn, post: func(cn tnet.Conn) { _ = tc.sendTCPF(cn) }}
		if c.uplink != nil {
			s.network = c.uplink.generation
		}
		if cfg.Account.ID != "" { // every installed session has passed PAUTH
			s.bye = tc.sendBye
		}
		s.state.Store(int32(StateRecovering))
		c.pool.slots = append(c.pool.slots, s)
	}
	c.initExit()
	return c, nil
}

// Ready reports whether at least one transport session is usable.
func (c *Client) Ready() bool {
	if c == nil || c.pool == nil {
		return false
	}
	for _, s := range c.pool.slots {
		if s.usable() && s.getConn() != nil {
			return true
		}
	}
	return false
}

// Close stops recovery, closes all transport sessions and returns once every
// goroutine of the client has ended. It is idempotent and safe to call
// concurrently, including while a session is being dialled.
func (c *Client) Close() error {
	if c == nil || c.pool == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		if c.cancel != nil {
			c.cancel()
		}
		var wg sync.WaitGroup
		for _, s := range c.pool.slots { // at once: each may take byeTimeout
			wg.Add(1)
			go func() { defer wg.Done(); s.close() }()
		}
		wg.Wait()
		c.udpPool.closeAll()
		c.bgMu.Lock() // root is cancelled: nothing is added from here on, wait under the lock
		c.bg.Wait()
		c.bgMu.Unlock()
	})
	return nil
}

func (c *Client) background(f func()) {
	c.bgMu.Lock()
	defer c.bgMu.Unlock()
	if c.root.Err() != nil {
		return
	}
	c.bg.Add(1)
	go func() { defer c.bg.Done(); f() }()
}

// connect performs the first dial of every session. A local setup error is
// returned. Anything that depends on the server (unreachable, refused account)
// is handed to background recovery, so the client comes up by itself later.
func (c *Client) connect() error {
	background := false
	for _, s := range c.pool.slots {
		if !background {
			conn, err := s.dial(c.root)
			if err == nil {
				if !s.install(conn) {
					return context.Canceled
				}
				continue
			}
			if c.root.Err() != nil {
				return c.root.Err()
			}
			var le *localError
			if errors.As(err, &le) {
				flog.Errorf("failed to create connection %d: %v", s.id, err)
				return err
			}
			var re *RefusedError
			if !errors.As(err, &re) || !re.Terminal() {
				flog.Warnf("connection %d not established (%v), retrying in the background", s.id, err)
			}
			wait, _ := s.note(err, 0, 0)
			s.start(func() {
				if s.pause(wait) {
					s.redial()
				}
			})
			background = true // do not stall startup on the remaining sessions
			continue
		}
		s.start(s.redial)
	}
	return nil
}

// Start connects and runs the client until ctx is cancelled or Close is called.
func (c *Client) Start(ctx context.Context) error {
	if !c.started.CompareAndSwap(false, true) {
		return errors.New("client already started")
	}
	context.AfterFunc(ctx, func() { c.Close() })
	if err := c.connect(); err != nil {
		c.Close()
		return err
	}
	for _, sl := range c.pool.slots {
		if !sl.start(sl.health) {
			return context.Canceled
		}
		lb := fmt.Sprintf(`session="%d"`, sl.id)
		metrics.Register(
			metrics.Gauge{Name: "paqet_session_state", Help: "0 healthy,1 degraded,2 recovering,3 failed,4 account refused", Labels: lb, Value: func() float64 { return float64(sl.St()) }},
			metrics.Gauge{Name: "paqet_session_active_streams", Help: "open streams", Labels: lb, Value: func() float64 { return float64(sl.active.Load()) }},
			metrics.Gauge{Name: "paqet_session_rtt_seconds", Help: "smoothed ping RTT", Labels: lb, Value: func() float64 { return float64(sl.rttNs.Load()) / 1e9 }},
			metrics.Gauge{Name: "paqet_session_streams_killed_total", Help: "streams open when their session was replaced", Labels: lb, Value: func() float64 { return float64(sl.StreamsKilled.Load()) }},
			metrics.Gauge{Name: "paqet_session_recoveries_total", Help: "completed recoveries", Labels: lb, Value: func() float64 { return float64(sl.Recoveries.Load()) }},
			metrics.Gauge{Name: "paqet_session_last_recovery_seconds", Help: "duration of last recovery", Labels: lb, Value: func() float64 { return float64(sl.LastRecovery.Load()) / 1e9 }},
		)
	}
	c.registerRefusalMetrics()
	c.background(func() { c.udpPool.ticker(c.root) })
	c.background(c.watchUplink)
	if c.cfg.Account.ID != "" {
		c.background(c.pollAccount)
	}
	metrics.Register(metrics.Gauge{Name: "paqet_client_ready", Help: "1 when at least one transport session is usable", Value: func() float64 {
		if c.Ready() {
			return 1
		}
		return 0
	}})

	ipv4Addr := "<nil>"
	ipv6Addr := "<nil>"
	if c.cfg.Network.IPv4.Addr != nil {
		ipv4Addr = c.cfg.Network.IPv4.Addr.IP.String()
	}
	if c.cfg.Network.IPv6.Addr != nil {
		ipv6Addr = c.cfg.Network.IPv6.Addr.IP.String()
	}
	flog.Infof("client IPv4:%s IPv6:%s -> %s (%d connections)", ipv4Addr, ipv6Addr, c.cfg.Server.Addr, len(c.pool.slots))
	return nil
}
