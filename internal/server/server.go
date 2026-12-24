package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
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

// Server accepts transport connections and proxies their streams.
type Server struct {
	// Version is reported by the node API.
	Version string

	cfg       *conf.Conf
	listener  tnet.Listener
	ready     atomic.Bool
	startedAt time.Time

	acctOnce sync.Once
	acctMgr  *accounts.Manager
	acctErr  error

	metricsOnce sync.Once
	unauthConns atomic.Int64
	streamsOpen atomic.Int64 // open proxy streams of all types
	nodeAPI     *http.Server
	stop        context.CancelFunc // ends all streams and background work
	background  sync.WaitGroup

	mu      sync.Mutex
	closing bool
	conns   map[*connState]struct{}
	wg      sync.WaitGroup // one per entry of conns
}

func New(cfg *conf.Conf) (*Server, error) {
	s := &Server{cfg: cfg}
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

// Start begins serving. Cancelling ctx only starts draining, see Shutdown: no
// new connections and streams are accepted, but open streams continue.
func (s *Server) Start(ctx context.Context) error {
	if err := s.initAccounts(); err != nil {
		return fmt.Errorf("accounts: %w", err)
	}
	listener, err := kcp.Listen(s.cfg.Transport.KCP, s.cfg.Network)
	if err != nil {
		return fmt.Errorf("could not start KCP listener: %w", err)
	}
	s.startedAt = time.Now()
	if err := s.startNodeAPI(); err != nil {
		listener.Close()
		return fmt.Errorf("could not start node API: %w", err)
	}
	registerStats()
	s.registerServerMetrics()
	s.serve(ctx, listener)
	flog.Infof("server listening for packets on :%d", s.cfg.Listen.Addr.Port)
	return nil
}

// serve accepts connections from listener in the background.
func (s *Server) serve(ctx context.Context, listener tnet.Listener) {
	base, stop := context.WithCancel(context.WithoutCancel(ctx))
	s.listener, s.stop = listener, stop
	s.background.Go(func() { s.listen(base, listener) })
	if mgr := s.accountsMgr(); mgr.Enabled() {
		s.background.Go(func() { mgr.Run(base) })
	}
	s.ready.Store(true)
	context.AfterFunc(ctx, s.drain)
}

func (s *Server) registerServerMetrics() {
	s.metricsOnce.Do(func() {
		mgr := s.accountsMgr()
		if mgr == nil {
			return
		}
		flag := func(f func() bool) func() float64 {
			return func() float64 {
				if f() {
					return 1
				}
				return 0
			}
		}
		count := func(a *atomic.Int64) func() float64 {
			return func() float64 { return float64(a.Load()) }
		}
		metrics.Register(
			metrics.Gauge{Name: "paqet_server_ready", Help: "1 when the server listener is ready", Value: flag(s.Ready)},
			metrics.Gauge{Name: "paqet_server_unauthenticated_connections", Help: "connections that have not authenticated yet", Value: count(&s.unauthConns)},
			metrics.Gauge{Name: "paqet_accounts_configured", Help: "configured server accounts", Value: func() float64 { return float64(mgr.Configured()) }},
			metrics.Gauge{Name: "paqet_accounts_enabled", Help: "1 when account authentication is enabled", Value: flag(mgr.Enabled)},
			metrics.Gauge{Name: "paqet_accounts_require_auth", Help: "1 when unauthenticated proxy streams are refused", Value: flag(mgr.Require)},
			metrics.Gauge{Name: "paqet_accounts_active_sessions", Help: "authenticated transport sessions", Value: func() float64 { return float64(mgr.ActiveSessions()) }},
			metrics.Gauge{Name: "paqet_account_sessions_replaced_total", Help: "silent sessions replaced by a new one of the same account", Value: count(&mgr.Replaced)},
			metrics.Gauge{Name: "paqet_account_auth_success_total", Help: "successful account authentications", Value: count(&mgr.AuthOK)},
			metrics.Gauge{Name: "paqet_account_auth_failures_total", Help: "failed account authentications", Value: count(&mgr.AuthFailures)},
			metrics.Gauge{Name: "paqet_account_streams_rejected_total", Help: "streams refused by account limits or lifecycle", Value: count(&mgr.Rejected)},
			metrics.Gauge{Name: "paqet_account_quota_rejections_total", Help: "authentications and streams refused because the traffic quota is used up", Value: count(&mgr.QuotaRejections)},
			metrics.Gauge{Name: "paqet_account_bandwidth_limited_total", Help: "reads/writes delayed by account bandwidth shaping", Value: count(&mgr.LimitedBytes)},
			metrics.Gauge{Name: "paqet_account_up_bytes_total", Help: "payload bytes received from clients of all accounts since start", Value: count(&mgr.UpBytes)},
			metrics.Gauge{Name: "paqet_account_down_bytes_total", Help: "payload bytes sent to clients of all accounts since start", Value: count(&mgr.DownBytes)},
			metrics.Gauge{Name: "paqet_account_state_flush_failures_total", Help: "failed writes of the account state file", Value: count(&mgr.FlushFailures)},
		)
	})
}

func (s *Server) listen(ctx context.Context, listener tnet.Listener) {
	delay := 50 * time.Millisecond
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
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
			delay = min(2*delay, 2*time.Second)
			continue
		}
		delay = 50 * time.Millisecond

		cs := &connState{conn: conn}
		if !s.addConn(cs) {
			conn.Close()
			continue
		}
		flog.Infof("accepted new connection from %s (local: %s)", conn.RemoteAddr(), conn.LocalAddr())
		statSessionsTotal.Add(1)
		statSessionsActive.Add(1)
		go func() {
			defer s.removeConn(cs)
			defer statSessionsActive.Add(-1)
			defer listener.DeleteClientTCPF(conn.RemoteAddr())
			s.handleConn(ctx, conn, cs)
		}()
	}
}

// addConn registers a connection; it fails once draining has begun.
func (s *Server) addConn(cs *connState) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	if s.conns == nil {
		s.conns = make(map[*connState]struct{})
	}
	s.conns[cs] = struct{}{}
	s.wg.Add(1)
	return true
}

func (s *Server) removeConn(cs *connState) {
	s.mu.Lock()
	delete(s.conns, cs)
	s.mu.Unlock()
	s.wg.Done()
}

func (s *Server) openConns() []*connState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Collect(maps.Keys(s.conns))
}

// drain stops accepting connections and streams. The KCP listener stays open
// because closing it would also end the live sessions, which share its socket;
// connections that still arrive are closed at once.
func (s *Server) drain() {
	s.ready.Store(false)
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	for _, cs := range s.openConns() {
		cs.drain()
	}
}

// Shutdown drains the server: idle connections are closed, open streams may
// finish until ctx is done, and whatever is left is then closed. Usage counters
// are saved last. It returns an error if streams had to be cut off or the
// counters could not be saved.
func (s *Server) Shutdown(ctx context.Context) error {
	s.drain()
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	var err error
	select {
	case <-done:
	case <-ctx.Done():
		err = fmt.Errorf("closed active connections: %w", ctx.Err())
	}

	if s.stop != nil {
		s.stop()
	}
	for _, cs := range s.openConns() {
		cs.conn.Close()
	}
	if s.listener != nil {
		_ = s.listener.Close()
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		flog.Warnf("some streams did not end in time")
	}
	s.background.Wait()
	s.stopNodeAPI()
	return errors.Join(err, s.accountsMgr().Close())
}
