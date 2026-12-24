package kcp

import (
	"fmt"
	"net"
	"sync"

	"github.com/xtaci/kcp-go/v5"

	"paqet/internal/conf"
	"paqet/internal/flog"
	"paqet/internal/metrics"
	"paqet/internal/socket"
	"paqet/internal/tnet"
)

type Listener struct {
	PacketConn net.PacketConn
	cfg        *conf.KCP
	listener   *kcp.Listener
	peers      *peerActivity
	guard      *replayGuard

	ready      chan tnet.Conn
	handshakes chan struct{} // semaphore of connections being set up
	done       chan struct{} // closed with err set once KCP accepts no more
	err        error

	closeOnce sync.Once
	closing   chan struct{} // closed by Close
}

func Listen(cfg *conf.KCP, netCfg conf.Network) (tnet.Listener, error) {
	nCfg := netCfg
	packetConn, err := socket.New(&nCfg)
	if err != nil {
		return nil, fmt.Errorf("kcp: failed to create packetconn: %w", err)
	}
	return ListenOn(cfg, packetConn)
}

// ListenOn is Listen over an existing packet conn, which the Listener owns.
func ListenOn(cfg *conf.KCP, packetConn net.PacketConn) (tnet.Listener, error) {
	peers := &peerActivity{PacketConn: packetConn}
	l, err := kcp.ServeConn(cfg.Block, cfg.Dshard, cfg.Pshard, peers)
	if err != nil {
		packetConn.Close()
		return nil, fmt.Errorf("kcp: failed to serve connection: %w", err)
	}

	ln := &Listener{
		PacketConn: packetConn, cfg: cfg, listener: l, peers: peers,
		ready:      make(chan tnet.Conn),
		handshakes: make(chan struct{}, maxHandshakes),
		done:       make(chan struct{}),
		closing:    make(chan struct{}),
	}
	if cfg.ReplayGuard {
		ln.guard = newReplayGuard(0, 0)
		metrics.Register(metrics.Gauge{Name: "paqet_replay_rejected_sessions_total", Help: "sessions rejected because their KCP conv was already seen (replayed capture)", Value: func() float64 {
			ln.guard.mu.Lock()
			defer ln.guard.mu.Unlock()
			return float64(ln.guard.Rejected)
		}})
	}
	registerSetupMetrics()
	go ln.acceptLoop()
	return ln, nil
}

var setupMetricsOnce sync.Once

func registerSetupMetrics() {
	setupMetricsOnce.Do(func() {
		metrics.Register(
			metrics.Gauge{Name: "paqet_tls_handshake_failures_total", Help: "server TLS handshakes that failed or timed out", Value: func() float64 { return float64(statHandshakeFailures.Load()) }},
			metrics.Gauge{Name: "paqet_tls_handshake_rejected_total", Help: "connections closed because too many were still being set up", Value: func() float64 { return float64(statHandshakeRejected.Load()) }},
			metrics.Gauge{Name: "paqet_silent_connections_closed_total", Help: "connections closed because no packet arrived from the peer", Value: func() float64 { return float64(statSilentClosed.Load()) }},
		)
	})
}

// acceptLoop turns KCP sessions into transport connections, each in its own
// goroutine, so a slow or silent peer never delays the others.
func (l *Listener) acceptLoop() {
	for {
		conn, err := l.listener.AcceptKCP()
		if err != nil {
			l.err = fmt.Errorf("kcp: failed to accept connection: %w", err)
			close(l.done)
			return
		}
		if l.guard != nil && !l.guard.fresh(conn.GetConv()) {
			conn.Close()
			continue
		}
		select {
		case l.handshakes <- struct{}{}:
			go func() {
				defer func() { <-l.handshakes }()
				l.deliver(conn)
			}()
		default:
			statHandshakeRejected.Add(1)
			conn.Close()
		}
	}
}

// deliver completes the transport stack on conn and hands it to Accept.
func (l *Listener) deliver(conn *kcp.UDPSession) {
	c, err := newConn(conn, l.cfg, l.peers, false)
	if err != nil {
		flog.Debugf("connection from %s dropped: %v", conn.RemoteAddr(), err)
		return
	}
	select {
	case l.ready <- c:
	case <-l.closing:
		c.Close()
	}
}

func (l *Listener) Accept() (tnet.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.done:
		return nil, l.err
	}
}

// Close stops the listener and closes every connection accepted from it: they
// all share its packet conn.
func (l *Listener) Close() error {
	l.closeOnce.Do(func() { close(l.closing) })
	err := l.listener.Close()
	if e := l.PacketConn.Close(); e != nil && err == nil {
		err = e
	}
	return err
}

func (l *Listener) Addr() net.Addr {
	return l.listener.Addr()
}

// tcpFlagSetter is implemented by the raw socket: it crafts the TCP flags of
// outgoing packets per client.
type tcpFlagSetter interface {
	SetClientTCPF(addr net.Addr, f []conf.TCPF)
	DeleteClientTCPF(addr net.Addr)
}

func (l *Listener) SetClientTCPF(addr net.Addr, f []conf.TCPF) {
	if s, ok := l.PacketConn.(tcpFlagSetter); ok {
		s.SetClientTCPF(addr, f)
	}
}

func (l *Listener) DeleteClientTCPF(addr net.Addr) {
	if s, ok := l.PacketConn.(tcpFlagSetter); ok {
		s.DeleteClientTCPF(addr)
	}
}
