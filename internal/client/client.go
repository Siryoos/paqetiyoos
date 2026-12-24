package client

import (
	"context"
	"fmt"

	"paqet/internal/conf"
	"paqet/internal/flog"
	"paqet/internal/metrics"
	"paqet/internal/tnet"
)

type Client struct {
	cfg     *conf.Conf
	pool    *pool
	udpPool *udpPool
	root    context.Context
	ex      exitState
}

func New(cfg *conf.Conf) (*Client, error) {
	c := &Client{
		cfg:     cfg,
		pool:    &pool{},
		udpPool: newUDPPool(),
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

// Close closes all transport sessions.
func (c *Client) Close() error {
	if c == nil || c.pool == nil {
		return nil
	}
	for _, s := range c.pool.slots {
		if cn := s.getConn(); cn != nil {
			_ = cn.Close()
		}
	}
	return nil
}

func (c *Client) Start(ctx context.Context) error {
	for i := range c.cfg.Transport.Conn {
		tc := &timedConn{cfg: c.cfg}
		s := &slot{id: i + 1, dial: tc.createConn, post: func(cn tnet.Conn) { tc.sendTCPF(cn) }}
		conn, err := s.dial()
		if err != nil {
			flog.Errorf("failed to create connection %d: %v", i+1, err)
			for _, o := range c.pool.slots {
				if cn := o.getConn(); cn != nil {
					cn.Close()
				}
			}
			return err
		}
		s.conn = conn
		c.pool.slots = append(c.pool.slots, s)
	}
	context.AfterFunc(ctx, func() {
		for _, s := range c.pool.slots {
			if cn := s.getConn(); cn != nil {
				cn.Close()
			}
		}
	})
	for _, s := range c.pool.slots {
		go s.health(ctx)
	}
	c.root = ctx
	for _, sl := range c.pool.slots {
		sl := sl
		lb := fmt.Sprintf(`session="%d"`, sl.id)
		metrics.Register(
			metrics.Gauge{Name: "paqet_session_state", Help: "0 healthy,1 degraded,2 recovering,3 failed", Labels: lb, Value: func() float64 { return float64(sl.St()) }},
			metrics.Gauge{Name: "paqet_session_active_streams", Help: "open streams", Labels: lb, Value: func() float64 { return float64(sl.active.Load()) }},
			metrics.Gauge{Name: "paqet_session_rtt_seconds", Help: "smoothed ping RTT", Labels: lb, Value: func() float64 { return float64(sl.rttNs.Load()) / 1e9 }},
			metrics.Gauge{Name: "paqet_session_streams_killed_total", Help: "streams open when their session was replaced", Labels: lb, Value: func() float64 { return float64(sl.StreamsKilled.Load()) }},
			metrics.Gauge{Name: "paqet_session_recoveries_total", Help: "completed recoveries", Labels: lb, Value: func() float64 { return float64(sl.Recoveries.Load()) }},
			metrics.Gauge{Name: "paqet_session_last_recovery_seconds", Help: "duration of last recovery", Labels: lb, Value: func() float64 { return float64(sl.LastRecovery.Load()) / 1e9 }},
		)
	}
	go c.udpPool.ticker(ctx)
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
