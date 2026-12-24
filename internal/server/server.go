package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/accounts"
	"paqet/internal/conf"
	"paqet/internal/flog"
	"paqet/internal/metrics"
	"paqet/internal/tnet"
	"paqet/internal/tnet/kcp"
)

type Server struct {
	cfg      *conf.Conf
	listener tnet.Listener
	ready    atomic.Bool
	closing  atomic.Bool

	acctOnce sync.Once
	acctMgr  *accounts.Manager
	acctErr  error

	metricsOnce sync.Once
	mu          sync.Mutex
	active      map[tnet.Conn]struct{}
	wg          sync.WaitGroup
}

func New(cfg *conf.Conf) (*Server, error) {
	s := &Server{cfg: cfg, active: make(map[tnet.Conn]struct{})}
	if err := s.initAccounts(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) initAccounts() error {
	s.acctOnce.Do(func() {
		if s.cfg == nil {
			return
		}
		s.acctMgr, s.acctErr = accounts.New(s.cfg.Accounts)
	})
	return s.acctErr
}

func (s *Server) accountsMgr() *accounts.Manager {
	if s == nil {
		return nil
	}
	_ = s.initAccounts()
	return s.acctMgr
}

// Ready reports whether the listener has started and shutdown has not begun.
func (s *Server) Ready() bool { return s != nil && s.ready.Load() }

func (s *Server) Start(ctx context.Context) error {
	if err := s.initAccounts(); err != nil {
		return fmt.Errorf("accounts: %w", err)
	}
	listener, err := kcp.Listen(s.cfg.Transport.KCP, s.cfg.Network)
	if err != nil {
		return fmt.Errorf("could not start KCP listener: %w", err)
	}
	s.listener = listener
	s.mu.Lock()
	if s.active == nil {
		s.active = make(map[tnet.Conn]struct{})
	}
	s.mu.Unlock()
	registerStats()
	s.registerServerMetrics()
	s.ready.Store(true)
	flog.Infof("server listening for packets on :%d", s.cfg.Listen.Addr.Port)

	go s.listen(ctx, listener)
	if s.accountsMgr().Enabled() {
		go s.sweepAccounts(ctx)
	}
	context.AfterFunc(ctx, func() {
		s.ready.Store(false)
		listener.Close()
	})

	return nil
}

func (s *Server) sweepAccounts(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if n := s.accountsMgr().Sweep(); n > 0 {
				flog.Infof("accounts: closed %d expired/disabled session(s)", n)
			}
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) registerServerMetrics() {
	s.metricsOnce.Do(func() {
		mgr := s.accountsMgr()
		g := func(name, help string, f func() float64) metrics.Gauge {
			return metrics.Gauge{Name: name, Help: help, Value: f}
		}
		metrics.Register(
			g("paqet_server_ready", "1 when the server listener is ready", func() float64 {
				if s.Ready() {
					return 1
				}
				return 0
			}),
			g("paqet_accounts_configured", "configured server accounts", func() float64 {
				if mgr == nil {
					return 0
				}
				return float64(mgr.Configured())
			}),
			g("paqet_accounts_enabled", "1 when account authentication is enabled", func() float64 {
				if mgr != nil && mgr.Enabled() {
					return 1
				}
				return 0
			}),
			g("paqet_accounts_require_auth", "1 when unauthenticated proxy streams are refused", func() float64 {
				if mgr != nil && mgr.Require() {
					return 1
				}
				return 0
			}),
			g("paqet_accounts_active_sessions", "authenticated transport sessions", func() float64 {
				if mgr == nil {
					return 0
				}
				return float64(mgr.ActiveSessions())
			}),
			g("paqet_account_auth_success_total", "successful account authentications", func() float64 {
				if mgr == nil {
					return 0
				}
				return float64(mgr.AuthOK.Load())
			}),
			g("paqet_account_auth_failures_total", "failed account authentications", func() float64 {
				if mgr == nil {
					return 0
				}
				return float64(mgr.AuthFailures.Load())
			}),
			g("paqet_account_streams_rejected_total", "streams refused by account limits or lifecycle", func() float64 {
				if mgr == nil {
					return 0
				}
				return float64(mgr.Rejected.Load())
			}),
			g("paqet_account_bandwidth_limited_total", "reads/writes delayed by account bandwidth shaping", func() float64 {
				if mgr == nil {
					return 0
				}
				return float64(mgr.LimitedBytes.Load())
			}),
		)
	})
}

func (s *Server) listen(ctx context.Context, listener tnet.Listener) {
	delay := 50 * time.Millisecond
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || s.closing.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			flog.Debugf("listener accept failed: %v (retrying in %v)", err, delay)
			t := time.NewTimer(delay)
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				return
			}
			delay *= 2
			if delay > 2*time.Second {
				delay = 2 * time.Second
			}
			continue
		}
		delay = 50 * time.Millisecond
		flog.Infof("accepted new connection from %s (local: %s)", conn.RemoteAddr(), conn.LocalAddr())

		statSessionsTotal.Add(1)
		statSessionsActive.Add(1)
		s.mu.Lock()
		if s.active == nil {
			s.active = make(map[tnet.Conn]struct{})
		}
		s.active[conn] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer statSessionsActive.Add(-1)
			defer conn.Close()
			defer s.listener.DeleteClientTCPF(conn.RemoteAddr())
			defer func() {
				s.mu.Lock()
				delete(s.active, conn)
				s.mu.Unlock()
			}()
			s.handleConn(ctx, conn)
		}()
	}
}

// Shutdown stops accepting new sessions, waits for active sessions up to the
// context deadline, then closes any remaining connections.
func (s *Server) Shutdown(ctx context.Context) error {
	s.closing.Store(true)
	s.ready.Store(false)
	if s.listener != nil {
		_ = s.listener.Close()
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
	}
	s.mu.Lock()
	conns := make([]tnet.Conn, 0, len(s.active))
	for c := range s.active {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	select {
	case <-done:
		return nil
	case <-time.After(500 * time.Millisecond):
		return ctx.Err()
	}
}
