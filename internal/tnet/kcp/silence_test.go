package kcp

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/conf"
	"paqet/internal/lab"
	"paqet/internal/tnet"
)

// 400 ms RTT, 5% loss, 1 Mbit/s and a queue that holds more than one window of
// 1024 segments, which take about 11 s to drain. In-order delivery then stalls
// for longer than the silence limit while the peer is alive.
var slowLink = lab.Profile{Delay: 200 * time.Millisecond, Jitter: 10 * time.Millisecond, Loss: 0.05, Rate: 1e6 / 8, Queue: 3000 * 1350}

func slowCfg() *conf.KCP {
	c := baseCfg("server")
	c.Rcvwnd, c.Sndwnd, c.Smuxktimeout = 1024, 1024, 30*time.Second
	return c
}

func udpAddr(c net.PacketConn) *net.UDPAddr { return c.LocalAddr().(*net.UDPAddr) }

// slowPair connects a client and a server over slowLink.
func slowPair(t *testing.T, seed int64) (cli, srv *Conn, l tnet.Listener) {
	t.Helper()
	return slowPairCfg(t, seed, slowCfg())
}

func slowPairCfg(t *testing.T, seed int64, cfg *conf.KCP) (cli, srv *Conn, l tnet.Listener) {
	t.Helper()
	pc := udpSocket(t)
	l, err := ListenOn(cfg, lab.Wrap(pc, slowLink, seed))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return slowDial(t, udpAddr(pc), cfg, seed+100), acceptOne(t, l), l
}

// slowDial also opens a stream, so that the server gets to see the session.
func slowDial(t *testing.T, addr *net.UDPAddr, cfg *conf.KCP, seed int64) *Conn {
	t.Helper()
	c, err := DialOn(addr, cfg, lab.Wrap(udpSocket(t), slowLink, seed))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if _, err := c.OpenStrm(); err != nil {
		t.Fatal(err)
	}
	return c.(*Conn)
}

func acceptOne(t *testing.T, l tnet.Listener) *Conn {
	t.Helper()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.(*Conn)
}

// pump sends from one end to the other until the connection ends. The
// result is the longest time in which nothing was delivered in order.
func pump(t *testing.T, from, to *Conn) (gap func() time.Duration) {
	t.Helper()
	_, gap = pumpCount(t, from, to)
	return gap
}

// pumpCount is pump that also counts the bytes. A stream that starts with 'P'
// is echoed instead.
func pumpCount(t *testing.T, from, to *Conn) (count *atomic.Int64, gap func() time.Duration) {
	t.Helper()
	st, err := from.OpenStrm()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 8<<10)
		for {
			if _, err := st.Write(buf); err != nil {
				return
			}
		}
	}()
	var longest, last atomic.Int64
	count = new(atomic.Int64)
	start := time.Now()
	mark := func(n int) {
		count.Add(int64(n))
		now := int64(time.Since(start))
		if g := now - last.Swap(now); g > longest.Load() {
			longest.Store(g)
		}
	}
	for _, c := range []*Conn{from, to} {
		go func() {
			for {
				st, err := c.AcceptStrm()
				if err != nil {
					return
				}
				go func() {
					defer st.Close()
					buf := make([]byte, 32<<10)
					for {
						n, err := st.Read(buf)
						if err != nil {
							return
						}
						if buf[0] == 'P' {
							st.Write(buf[:1])
							return
						}
						mark(n)
					}
				}()
			}
		}()
	}
	return count, func() time.Duration {
		return max(time.Duration(longest.Load()), time.Since(start)-time.Duration(last.Load()))
	}
}

// The slow link stalls delivery but is never silent, in either direction.
func TestSlowLinkIsNotSilent(t *testing.T) {
	t.Parallel()
	const run = 50 * time.Second
	var wg sync.WaitGroup
	var worstGap atomic.Int64
	for seed := range int64(3) {
		for _, download := range []bool{true, false} {
			cli, srv, _ := slowPair(t, 10*seed+1)
			from, to := cli, srv
			if download {
				from, to = srv, cli
			}
			gap := pump(t, from, to)
			wg.Go(func() {
				var silent time.Duration
				for start := time.Now(); time.Since(start) < run; time.Sleep(20 * time.Millisecond) {
					if cli.Closed() || srv.Closed() {
						t.Errorf("seed %d download %v: live session closed after %v", seed, download, time.Since(start))
						return
					}
					a, _ := cli.Silence()
					b, _ := srv.Silence()
					silent = max(silent, a, b)
				}
				g := gap()
				t.Logf("seed %d download %v: longest silence %v, longest delivery stall %v", seed, download, silent, g)
				if silent > takeoverSilence/2 {
					t.Errorf("seed %d download %v: a live peer was silent for %v", seed, download, silent)
				}
				for w := worstGap.Load(); int64(g) > w && !worstGap.CompareAndSwap(w, int64(g)); w = worstGap.Load() {
				}
			})
		}
	}
	wg.Wait()
	if g := time.Duration(worstGap.Load()); g < 8*time.Second {
		t.Errorf("longest stall %v: the link does not exercise the problem", g)
	}
}

// A new connection may hear nothing for longer than the silence limit while
// the link still drains the window of the previous one.
func TestNewConnectionSurvivesBacklog(t *testing.T) {
	t.Parallel()
	old, srv, l := slowPair(t, 7)
	pump(t, srv, old)
	time.Sleep(6 * time.Second)
	addr := l.Addr()
	old.Close()

	start := time.Now()
	c := slowDial(t, addr.(*net.UDPAddr), slowCfg(), 8)
	go echoServer(l)
	st, err := c.OpenStrm()
	if err != nil {
		t.Fatal(err)
	}
	st.SetDeadline(time.Now().Add(45 * time.Second))
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(st, make([]byte, 4)); err != nil {
		t.Fatalf("new connection failed after %v (closed %v): %v", time.Since(start), c.Closed(), err)
	}
	t.Logf("first answer after %v", time.Since(start))
}

// Without the silence rule both of these take the 30 s keepalive timeout.
func TestDeadPeerIsNoticed(t *testing.T) {
	t.Parallel()
	for _, tls := range []bool{false, true} {
		name, scfg, ccfg := "plain", slowCfg(), slowCfg()
		if tls {
			s, c := tlsConfigs(t)
			name, scfg, ccfg = "tls", withTLS(scfg, s), withTLS(ccfg, c)
		}
		noticed := func(t *testing.T, c *Conn) {
			t.Helper()
			start := time.Now()
			for !c.Closed() {
				if time.Since(start) > silenceTimeout+5*time.Second {
					t.Fatalf("still open after %v", time.Since(start))
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Logf("noticed after %v", time.Since(start))
		}
		dial := func(t *testing.T, addr *net.UDPAddr) *Conn {
			t.Helper()
			c, err := DialOn(addr, ccfg, udpSocket(t))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			st, err := c.OpenStrm()
			if err != nil {
				t.Fatal(err)
			}
			checkEcho(t, st) // far more than setupRcvwnd segments
			return c.(*Conn)
		}
		t.Run(name+" client vanishes", func(t *testing.T) {
			t.Parallel()
			l, addr := listenUDP(t, scfg)
			accepted := make(chan *Conn, 1)
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				accepted <- c.(*Conn)
				for {
					st, err := c.AcceptStrm()
					if err != nil {
						return
					}
					go io.Copy(st, st)
				}
			}()
			c := dial(t, addr)
			srv := <-accepted
			c.Close()
			noticed(t, srv)
		})
		t.Run(name+" server restarts", func(t *testing.T) {
			t.Parallel()
			l, addr := listenUDP(t, scfg)
			go echoServer(l)
			c := dial(t, addr)
			l.Close()
			pc, err := net.ListenPacket("udp", addr.String())
			if err != nil {
				t.Fatal(err)
			}
			l2, err := ListenOn(scfg, pc)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { l2.Close() })
			go echoServer(l2)
			noticed(t, c)
			dial(t, addr) // the restarted server serves new connections
		})
	}
}

// An idle connection stays open: keepalives count as activity.
func TestIdleConnectionIsNotSilent(t *testing.T) {
	t.Parallel()
	l, addr := listenUDP(t, slowCfg())
	go echoServer(l)
	c, err := DialOn(addr, slowCfg(), udpSocket(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(silenceTimeout + 5*time.Second)
	st, err := c.OpenStrm()
	if err != nil {
		t.Fatal(err)
	}
	checkEcho(t, st)
}

type countPacketConn struct {
	net.PacketConn
	bulk  atomic.Int64
	small atomic.Int64
}

func (c *countPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) >= minDataPacket {
		c.bulk.Add(1)
	} else {
		c.small.Add(1)
	}
	return len(b), nil
}

func TestSilentPeerSuppressesBulkPackets(t *testing.T) {
	t.Parallel()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41234}
	sink := &countPacketConn{}
	pa := &peerActivity{PacketConn: sink}
	lh, forget := pa.watch(dst, 50*time.Millisecond)
	defer forget()

	bulk := make([]byte, minDataPacket+100)
	small := make([]byte, 64)

	// Before first packet heard, silence() is 0: bulk passes.
	pa.WriteTo(bulk, dst)
	if sink.bulk.Load() != 1 {
		t.Fatalf("expected initial bulk packet to pass, got %d", sink.bulk.Load())
	}

	// Mark peer heard, wait past suppressAfter: bulk is suppressed, small still passes.
	lh.touch()
	time.Sleep(70 * time.Millisecond)
	pa.WriteTo(bulk, dst)
	pa.WriteTo(small, dst)
	if sink.bulk.Load() != 1 {
		t.Fatalf("expected bulk packet suppressed after silence, got %d", sink.bulk.Load())
	}
	if sink.small.Load() != 1 {
		t.Fatalf("expected small control packet to pass during silence, got %d", sink.small.Load())
	}

	// Hearing from the peer resumes bulk packets immediately.
	lh.touch()
	pa.WriteTo(bulk, dst)
	if sink.bulk.Load() != 2 {
		t.Fatalf("expected bulk packet to resume after peer activity, got %d", sink.bulk.Load())
	}
}

func TestRetransGuardBoundsSpuriousStorms(t *testing.T) {
	t.Parallel()
	var srtt atomic.Int32
	srtt.Store(200) // fast/shallow-buffer path
	g := newRetransGuard(srtt.Load, 1350, 64, 0, 0)

	// Drain initial 1.25*64 = 80 packets of credit.
	for range 80 {
		if !g.allow(1350) {
			t.Fatal("initial credit window unexpectedly denied")
		}
	}
	// While SRTT < retransGuardSRTTMs, fast/shallow-buffer links are never throttled.
	for range 100 {
		if !g.allow(1350) {
			t.Fatal("fast path (srtt < 1200ms) must not be throttled")
		}
	}

	// Once SRTT indicates a standing multi-second queue, excess retransmissions are bounded.
	srtt.Store(2500)
	if !g.allow(1350) { // first trickle allowed
		t.Fatal("expected first recovery trickle packet")
	}
	if g.allow(1350) { // immediate storm burst denied
		t.Fatal("expected spurious burst to be denied when srtt >= 1200ms and credit empty")
	}

	// Incoming peer ACK clocks recovery credit immediately.
	g.onRecv()
	if !g.allow(1350) {
		t.Fatal("expected ACK-clocked recovery packet to be allowed")
	}

	// Paying off initDebt (64*1350) then advancing refills at 1.35x.
	g.onWrite(64 * 1350)
	if g.allow(1350) {
		t.Fatal("initDebt writes should not refill credit")
	}
	g.onWrite(10 * 1350)
	allowed := 0
	for range 20 {
		if g.allow(1350) {
			allowed++
		}
	}
	if allowed != 13 { // floor(10 * 1.35) = 13
		t.Fatalf("expected 13 refilled packets after 10 accepted, got %d", allowed)
	}

	// setWnd scales maxCredit cleanly.
	g.setWnd(128)
	if g.maxCredit != 128*1350*5/4 {
		t.Fatalf("unexpected maxCredit after setWnd: %d", g.maxCredit)
	}
}
