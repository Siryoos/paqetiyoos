package client

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"paqet/internal/conf"
	"paqet/internal/lab"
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

// EXPERIMENT: prints its table by failing. Replaced by assertions once read.
func TestSlowLinkExperiment(t *testing.T) {
	var mu sync.Mutex
	var out []string
	add := func(f string, a ...any) { mu.Lock(); out = append(out, fmt.Sprintf(f, a...)); mu.Unlock() }
	var wg sync.WaitGroup
	run := func(f func()) { wg.Add(1); go func() { defer wg.Done(); f() }() } // t.Parallel is limited to GOMAXPROCS
	{
		for _, c := range []linkCfg{{1024, 8 * time.Second}, {1024, 20 * time.Second}, {1024, 30 * time.Second}, {512, 8 * time.Second}, {128, 8 * time.Second}} {
			for seed := int64(1); seed <= 6; seed++ {
				run(func() {
					n := newSlowNet(t, c, seed)
					r := n.download(t, n.dial(t), 60*time.Second)
					add("wnd=%d timeout=%v seed=%d died=%v maxgap=%v kib=%d", c.wnd, c.timeout, seed, r.died.Round(time.Millisecond), r.maxGap.Round(time.Millisecond), r.bytes>>10)
				})
			}
		}
		for seed := int64(1); seed <= 6; seed++ {
			run(func() {
				n := newSlowNet(t, linkCfg{1024, 8 * time.Second}, seed)
				tc := &timedConn{cfg: &conf.Conf{Account: conf.ClientAccount{ID: "a", Token: "t"}}}
				t0 := time.Now()
				c1, err := tc.setup(context.Background(), n.dial(t))
				if err != nil {
					add("reauth seed=%d first: %v after %v", seed, err, time.Since(t0))
					return
				}
				first := time.Since(t0)
				n.download(t, c1, 5*time.Second)
				c1.Close()
				t0 = time.Now()
				st, _ := n.dial(t).OpenStrm()
				(&protocol.Proto{Type: protocol.PAUTH, AccountID: "a", Token: "t"}).Write(st)
				st.SetDeadline(time.Now().Add(60 * time.Second))
				var r protocol.Proto
				err = r.Read(st)
				add("reauth seed=%d first=%v second=%v err=%v", seed, first.Round(time.Millisecond), time.Since(t0).Round(time.Millisecond), err)
			})
		}
	}
	wg.Wait()
	t.Fatalf("results:\n%s", strings.Join(out, "\n"))
}
