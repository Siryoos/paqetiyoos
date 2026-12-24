package client

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"paqet/internal/lab"
	"paqet/internal/profile"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
	tk "paqet/internal/tnet/kcp"
)

// The link of docs/UPGRADE-REPORT.md section 3.5: 400 ms RTT, 5% loss, 1 Mbit/s
// and a queue of 3000 packets, which holds far more than one KCP window.
var slowLink = lab.Profile{Delay: 200 * time.Millisecond, Jitter: 10 * time.Millisecond, Loss: 0.05, Rate: 1e6 / 8, Queue: 3000 * 1350}

type linkCfg struct {
	wnd     int
	timeout time.Duration // smux keepalive timeout
}

// tune mirrors aplConf/smuxConf of internal/tnet/kcp for mode "fast".
func (l linkCfg) tune(s *kcp.UDPSession) *smux.Config {
	s.SetNoDelay(0, 30, 2, 1)
	s.SetWindowSize(l.wnd, l.wnd)
	s.SetMtu(1350)
	s.SetWriteDelay(true)
	s.SetACKNoDelay(false)
	s.SetStreamMode(true)
	c := smux.DefaultConfig()
	c.Version, c.MaxFrameSize = 2, 65535
	c.MaxReceiveBuffer, c.MaxStreamBuffer = 4<<20, 2<<20
	c.KeepAliveInterval, c.KeepAliveTimeout = 2*time.Second, l.timeout
	return c
}

type slowNet struct {
	cfg  linkCfg
	addr string
	seed int64
	n    atomic.Int64
	l    *kcp.Listener
}

// newSlowNet runs a minimal paqet server behind the emulated bottleneck. A
// PTCP stream is answered with an endless download.
func newSlowNet(t *testing.T, cfg linkCfg, seed int64) *slowNet {
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := kcp.ServeConn(nil, 0, 0, lab.Wrap(raw, slowLink, seed))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); raw.Close() })
	go func() {
		for {
			u, err := l.AcceptKCP()
			if err != nil {
				return
			}
			sess, err := smux.Server(u, cfg.tune(u))
			if err != nil {
				return
			}
			go func() {
				defer sess.Close()
				for {
					st, err := sess.AcceptStream()
					if err != nil {
						return
					}
					go serveSlow(st)
				}
			}()
		}
	}()
	return &slowNet{cfg: cfg, addr: raw.LocalAddr().String(), seed: seed, l: l}
}

func serveSlow(st *smux.Stream) {
	defer st.Close()
	var p protocol.Proto
	if p.Read(st) != nil {
		return
	}
	switch p.Type {
	case protocol.PPING:
		(&protocol.Proto{Type: protocol.PPONG}).Write(st)
	case protocol.PAUTH:
		(&protocol.Proto{Type: protocol.PACK}).Write(st)
	case protocol.PTCP:
		buf := make([]byte, 8<<10)
		for {
			if _, err := st.Write(buf); err != nil {
				return
			}
		}
	}
}

func (n *slowNet) dial(t *testing.T) tnet.Conn {
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u, err := kcp.NewConn(n.addr, nil, 0, 0, lab.Wrap(raw, slowLink, n.seed*100+n.n.Add(1)))
	if err != nil {
		t.Fatal(err)
	}
	sess, err := smux.Client(u, n.cfg.tune(u))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.Close(); u.Close(); raw.Close() })
	return &tk.Conn{UDPSession: u, Session: sess}
}

type download struct {
	died   time.Duration // 0 = the session outlived the run
	maxGap time.Duration // longest time without any in-order byte
	bytes  int64
}

// download keeps two streams busy for d and watches the session.
func (n *slowNet) download(t *testing.T, conn tnet.Conn, d time.Duration) (r download) {
	var last, total atomic.Int64
	start := time.Now()
	last.Store(0)
	var gap atomic.Int64
	var wg sync.WaitGroup
	for range 2 {
		st, err := conn.OpenStrm()
		if err != nil {
			t.Fatal(err)
		}
		if err := (&protocol.Proto{Type: protocol.PTCP, Addr: &tnet.Addr{Host: "example.com", Port: 80}}).Write(st); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 32<<10)
			for {
				k, err := st.Read(buf)
				if err != nil {
					return
				}
				now := int64(time.Since(start))
				if g := now - last.Swap(now); g > gap.Load() {
					gap.Store(g)
				}
				total.Add(int64(k))
			}
		}()
	}
	for time.Since(start) < d && !conn.Closed() {
		time.Sleep(50 * time.Millisecond)
	}
	if conn.Closed() {
		r.died = time.Since(start)
	}
	if g := int64(time.Since(start)) - last.Load(); g > gap.Load() {
		gap.Store(g)
	}
	r.maxGap, r.bytes = time.Duration(gap.Load()), total.Load()
	return r
}

// eachSeed runs f for n seeds at once (t.Parallel is limited to GOMAXPROCS).
func eachSeed(n int, f func(seed int64)) {
	var wg sync.WaitGroup
	for seed := int64(1); seed <= int64(n); seed++ {
		wg.Add(1)
		go func() { defer wg.Done(); f(seed) }()
	}
	wg.Wait()
}

func skipSlow(t *testing.T) {
	if testing.Short() {
		t.Skip("emulates a slow link in real time")
	}
	t.Parallel()
}

// Characterises the early failure of UPGRADE-REPORT.md section 3.5. One window
// of 1024 segments queues for about 11 s at 1 Mbit/s. A lost segment is
// retransmitted behind that queue, KCP delivers nothing in order meanwhile, and
// an 8 s smux keepalive takes the live session for dead.
func TestSlowLinkKeepaliveKillsLiveSession(t *testing.T) {
	skipSlow(t)
	var died atomic.Int32
	eachSeed(4, func(seed int64) {
		n := newSlowNet(t, linkCfg{1024, 8 * time.Second}, seed)
		if n.download(t, n.dial(t), 50*time.Second).died > 0 {
			died.Add(1)
		}
	})
	if died.Load() == 0 {
		t.Fatal("no session died: the emulated link no longer reproduces the defect, so the survival test proves nothing")
	}
}

// The same link and window with the keepalive timeout that imported profiles use.
func TestSlowLinkSessionSurvives(t *testing.T) {
	skipSlow(t)
	var stalled atomic.Int32
	eachSeed(4, func(seed int64) {
		n := newSlowNet(t, linkCfg{1024, profile.KeepaliveTimeout}, seed)
		r := n.download(t, n.dial(t), 50*time.Second)
		if r.died > 0 {
			t.Errorf("seed %d: live session closed after %v (longest stall %v, %d KiB)", seed, r.died, r.maxGap, r.bytes>>10)
		}
		if r.maxGap > 8*time.Second {
			stalled.Add(1)
		}
	})
	if stalled.Load() == 0 {
		t.Fatal("no stall above 8 s: the link does not exercise the defect")
	}
}

// Reconnecting while the server still drains the previous session's window must
// authenticate instead of timing out in a loop.
func TestSlowLinkReauthenticatesBehindBacklog(t *testing.T) {
	skipSlow(t)
	tc := &timedConn{cfg: accountCfg(1)}
	eachSeed(6, func(seed int64) {
		n := newSlowNet(t, linkCfg{1024, profile.KeepaliveTimeout}, seed)
		c1, err := tc.setup(context.Background(), n.dial(t))
		if err != nil {
			t.Errorf("seed %d: first authentication: %v", seed, err)
			return
		}
		n.download(t, c1, 5*time.Second)
		c1.Close()
		start := time.Now()
		if _, err := tc.setup(context.Background(), n.dial(t)); err != nil {
			t.Errorf("seed %d: authentication behind the backlog failed after %v: %v", seed, time.Since(start), err)
			return
		}
		t.Logf("seed %d: authenticated behind the backlog in %v", seed, time.Since(start))
	})
}
