package kcp

import (
	"crypto/sha256"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"paqet/internal/conf"
	"paqet/internal/lab"
)

// baseCfg mirrors the defaults in conf.KCP.setDefaults (fast mode).
func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func baseCfg(role string) *conf.KCP {
	c := &conf.KCP{Mode: "fast", MTU: 1350, Smuxbuf: 4 << 20, Streambuf: 2 << 20,
		Smuxkalive: 2 * time.Second, Smuxktimeout: 8 * time.Second}
	if role == "server" {
		c.Rcvwnd, c.Sndwnd = envInt("PAQET_SRV_RCV", 1024), envInt("PAQET_SRV_SND", 1024)
	} else {
		c.Rcvwnd, c.Sndwnd = envInt("PAQET_CLI_RCV", 512), envInt("PAQET_CLI_SND", 128)
	}
	return c
}

type pair struct {
	cli, srv *smux.Session
	cc, sc   *lab.Conn
	close    func()
}

// newPair builds KCP+smux over two emulated one-way links.
// up = client->server profile, down = server->client profile.
func newPair(tb testing.TB, ccfg, scfg *conf.KCP, up, down lab.Profile) *pair {
	key := make([]byte, 32)
	blk, _ := kcp.NewAESBlockCrypt(key)
	sraw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	craw, _ := net.ListenPacket("udp", "127.0.0.1:0")
	sc := lab.Wrap(sraw, down, 1)
	cc := lab.Wrap(craw, up, 2)
	l, err := kcp.ServeConn(blk, 0, 0, sc)
	if err != nil {
		tb.Fatal(err)
	}
	cu, err := kcp.NewConn(sraw.LocalAddr().String(), blk, 0, 0, cc)
	if err != nil {
		tb.Fatal(err)
	}
	aplConf(cu, ccfg)
	cli, _ := smux.Client(cu, smuxConf(ccfg))
	var srv *smux.Session
	done := make(chan struct{})
	go func() {
		su, err := l.AcceptKCP()
		if err != nil {
			return
		}
		aplConf(su, scfg)
		srv, _ = smux.Server(su, smuxConf(scfg))
		close(done)
	}()
	// KCP server only sees the session after first data; open a stream.
	st, _ := cli.OpenStream()
	st.Write([]byte{0})
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		tb.Fatal("accept timeout")
	}
	ss, err := srv.AcceptStream()
	if err != nil {
		tb.Fatal(err)
	}
	io.ReadFull(ss, make([]byte, 1))
	st.Close()
	ss.Close()
	return &pair{cli, srv, cc, sc, func() { cli.Close(); srv.Close(); l.Close(); cu.Close() }}
}

// transfer moves n bytes in one direction over `streams` parallel streams,
// verifying sha256. upload=true sends client->server.
func transfer(tb testing.TB, p *pair, n int64, streams int, upload bool) time.Duration {
	src, dst := p.srv, p.cli
	if upload {
		src, dst = p.cli, p.srv
	}
	per := n / int64(streams)
	var wg sync.WaitGroup
	errs := make(chan error, streams*2)
	start := time.Now()
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var s *smux.Stream
			var r *smux.Stream
			var err error
			ch := make(chan struct{})
			go func() { r, err = dst.AcceptStream(); close(ch) }()
			s, e2 := src.OpenStream()
			if e2 != nil {
				errs <- e2
				return
			}
			s.Write([]byte{1}) // smux opens lazily on peer
			<-ch
			if err != nil {
				errs <- err
				return
			}
			io.ReadFull(r, make([]byte, 1))
			sum := sha256.New()
			go func() {
				rng := rand.New(rand.NewSource(int64(i)))
				buf := make([]byte, 32<<10)
				h := sha256.New()
				for left := per; left > 0; {
					m := int64(len(buf))
					if left < m {
						m = left
					}
					rng.Read(buf[:m])
					h.Write(buf[:m])
					if _, e := s.Write(buf[:m]); e != nil {
						fmt.Println("WRITE ERR", e, "cli closed", p.cli.IsClosed(), "srv closed", p.srv.IsClosed())
						return
					}
					left -= m
				}
				sumCh <- [2]any{i, h.Sum(nil)}
				s.Close()
			}()
			got, e := readAll(sum, r)
			if e != nil || got != per {
				errs <- fmt.Errorf("stream %d: got %d/%d err=%v cliClosed=%v srvClosed=%v", i, got, per, e, p.cli.IsClosed(), p.srv.IsClosed())
				return
			}
			want := waitSum(i)
			if string(want) != string(sum.Sum(nil)) {
				errs <- fmt.Errorf("stream %d checksum mismatch", i)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		tb.Fatal(e)
	}
	return time.Since(start)
}

var (
	sumCh  = make(chan [2]any, 1024)
	sumMu  sync.Mutex
	sumMap = map[int][]byte{}
)

func waitSum(i int) []byte {
	for {
		sumMu.Lock()
		if v, ok := sumMap[i]; ok {
			delete(sumMap, i)
			sumMu.Unlock()
			return v
		}
		sumMu.Unlock()
		v := <-sumCh
		sumMu.Lock()
		sumMap[v[0].(int)] = v[1].([]byte)
		sumMu.Unlock()
	}
}

type scenario struct {
	name    string
	rtt     time.Duration
	loss    float64
	mbps    int // bottleneck each way
	size    int64
	streams int
}

// TestBaseline prints goodput for the current default config across a grid.
// Run: PAQET_LAB=1 go test ./internal/tnet/kcp -run TestBaseline -v -timeout 30m
func TestBaseline(t *testing.T) {
	if os.Getenv("PAQET_LAB") == "" {
		t.Skip("set PAQET_LAB=1")
	}
	var grid []scenario
	rtts, losses := []time.Duration{20, 100, 200, 300}, []float64{0, 0.01, 0.05}
	if os.Getenv("PAQET_GRID") == "small" {
		rtts, losses = []time.Duration{20, 100, 200}, []float64{0, 0.01}
	}
	for _, rtt := range rtts {
		for _, loss := range losses {
			grid = append(grid, scenario{rtt: rtt * time.Millisecond, loss: loss, mbps: 100, size: 24 << 20, streams: 1})
		}
	}
	for _, sc := range grid {
		for _, dir := range []bool{true, false} {
			prof := lab.Profile{Delay: sc.rtt / 2, Jitter: sc.rtt / 20, Loss: sc.loss, Rate: int64(sc.mbps) * 125000}
			p := newPair(t, baseCfg("client"), baseCfg("server"), prof, prof)
			d := transfer(t, p, sc.size, sc.streams, dir)
			name := "down"
			if dir {
				name = "up"
			}
			fmt.Printf("RESULT rtt=%v loss=%.3f dir=%s streams=%d goodput=%.2f Mbps\n", sc.rtt, sc.loss, name, sc.streams, float64(sc.size)*8/d.Seconds()/1e6)
			p.close()
		}
	}
}

func readAll(h io.Writer, r io.Reader) (int64, error) {
	buf := make([]byte, 64<<10)
	var n int64
	for {
		m, err := r.Read(buf)
		h.Write(buf[:m])
		n += int64(m)
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
	}
}

// TestPingUnderLoad measures PING round-trip latency on the same session
// while a bulk upload saturates a slow, lossy link (validates the health
// policy: ping latency can exceed the ping timeout on a healthy busy session).
func TestPingUnderLoad(t *testing.T) {
	if os.Getenv("PAQET_LAB") == "" {
		t.Skip("set PAQET_LAB=1")
	}
	prof := lab.Profile{Delay: 150 * time.Millisecond, Jitter: 15 * time.Millisecond, Loss: 0.05, Rate: 3 * 125000}
	p := newPair(t, baseCfg("client"), baseCfg("server"), prof, prof)
	defer p.close()
	// echo server for ping streams
	go func() {
		for {
			st, err := p.srv.AcceptStream()
			if err != nil {
				return
			}
			go func() {
				b := make([]byte, 1)
				if _, err := io.ReadFull(st, b); err != nil {
					return
				}
				if b[0] == 'P' {
					st.Write(b)
					st.Close()
					return
				}
				buf := make([]byte, 64<<10)
				for {
					if _, err := st.Read(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	bulk, _ := p.cli.OpenStream()
	bulk.Write([]byte{'B'})
	stop := make(chan struct{})
	go func() {
		buf := make([]byte, 32<<10)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := bulk.Write(buf); err != nil {
				return
			}
		}
	}()
	var lats []time.Duration
	for i := 0; i < 8; i++ {
		time.Sleep(3 * time.Second)
		t0 := time.Now()
		st, _ := p.cli.OpenStream()
		st.SetDeadline(time.Now().Add(60 * time.Second))
		st.Write([]byte{'P'})
		_, err := io.ReadFull(st, make([]byte, 1))
		lats = append(lats, time.Since(t0))
		if err != nil {
			t.Logf("ping error: %v", err)
		}
		st.Close()
	}
	close(stop)
	fmt.Printf("RESULT ping-under-load latencies: %v (pingTimeout=%v)\n", lats, pingTimeout)
}

// TestPerfGate is the CI performance-regression gate. It compares the shipped client
// defaults against the previous release's defaults inside the same run, so absolute
// runner speed cancels out. Enable with PAQET_PERF_GATE=1.
func TestPerfGate(t *testing.T) {
	if os.Getenv("PAQET_PERF_GATE") == "" {
		t.Skip("set PAQET_PERF_GATE=1")
	}
	run := func(cliRcv, cliSnd int, upload bool) float64 {
		best := 0.0
		for i := 0; i < 3; i++ { // best of 3 keeps shared-runner noise out
			c, s := baseCfg("client"), baseCfg("server")
			c.Rcvwnd, c.Sndwnd = cliRcv, cliSnd
			prof := lab.Profile{Delay: 50 * time.Millisecond, Jitter: 2 * time.Millisecond, Rate: 100 * 125000}
			p := newPair(t, c, s, prof, prof)
			d := transfer(t, p, 12<<20, 1, upload)
			p.close()
			if g := float64(12<<20) * 8 / d.Seconds() / 1e6; g > best {
				best = g
			}
		}
		return best
	}
	for _, dir := range []struct {
		name   string
		upload bool
		min    float64
	}{{"up", true, 1.5}, {"down", false, 0.95}} {
		old := run(512, 128, dir.upload)   // previous release defaults
		now := run(1024, 1024, dir.upload) // current defaults (internal/conf/kcp.go)
		t.Logf("PERFGATE dir=%s old=%.1f Mbps new=%.1f Mbps ratio=%.2f (min %.2f)", dir.name, old, now, now/old, dir.min)
		if now/old < dir.min {
			t.Errorf("%s regression: new defaults %.1f Mbps vs old %.1f (need >= %.2fx)", dir.name, now, old, dir.min)
		}
	}
}
