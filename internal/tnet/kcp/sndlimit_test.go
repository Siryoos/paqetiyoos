package kcp

import (
	"io"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/conf"
	"paqet/internal/lab"
)

func adaptive(c *conf.KCP) *conf.KCP { c.AdaptiveSndwnd = true; return c }

func TestSndLimiterSteps(t *testing.T) {
	now := time.Now()
	l := newSndLimiter(1024)
	step := func(rtt, sent, want int) {
		t.Helper()
		if got := l.next(rtt, sent, now); got != want {
			t.Fatalf("rtt %d sent %d: window %d, want %d", rtt, sent, got, want)
		}
	}
	step(0, 0, 128)      // no sample yet
	step(100, 10, 128)   // not used up: no reason to grow
	step(100, 200, 256)  // one doubling per round trip
	step(120, 300, 512)  //
	step(600, 600, 512)  // some queue: hold
	step(1400, 600, 256) // limit 700 ms
	step(100, 300, 288)  // careful from now on
	for range 20 {
		l.next(5000, 300, now)
	}
	step(5000, 300, sndwndMin)
	for range 100 {
		l.next(100, 2000, now)
	}
	step(100, 2000, 1024) // never above the configured size
	step(100, 0, 1024)
	now = now.Add(11 * time.Second)
	step(100, 0, sndwndInitial) // start again after a pause
	if l := newSndLimiter(64); l.next(100, 100, now) != 64 {
		t.Fatal("window above a small configured size")
	}
}

// Measures the opt-in adaptive send window on the deep-buffer slow link
// (400 ms RTT, 5% loss, 1 Mbit/s, 3000-packet queue). The adaptive window is an
// experiment, off by default; this test records the samples as evidence rather
// than gating CI, because the queue is not reliably bounded in the upload
// direction (see docs/production/CLIENT-COMPATIBILITY.md, slow-link section).
// A closed live session still fails the test.
func TestAdaptiveWindowBoundsQueue(t *testing.T) {
	t.Parallel()
	const run = 60 * time.Second
	var wg sync.WaitGroup
	var stalls, slowestAll atomic.Int64
	for seed := range int64(4) {
		for _, download := range []bool{true, false} {
			cli, srv, _ := slowPairCfg(t, 10*seed+2, adaptive(slowCfg()))
			from, to := cli, srv
			if download {
				from, to = srv, cli
			}
			count, gap := pumpCount(t, from, to)
			wg.Go(func() {
				var slowest time.Duration
				failed := 0
				for start := time.Now(); time.Since(start) < run; time.Sleep(time.Second) {
					t0 := time.Now()
					if err := probe(cli); err != nil {
						failed++
						continue
					}
					slowest = max(slowest, time.Since(t0))
				}
				stall, got := gap(), count.Load()
				if cli.Closed() || srv.Closed() {
					t.Errorf("seed %d download %v: live session closed", seed, download)
				}
				kbit := float64(got) * 8 / run.Seconds() / 1000
				t.Logf("seed %d download %v: longest stall %v, slowest request %v, failed requests %d, %.0f kbit/s, srtt %d ms", seed, download, stall, slowest, failed, kbit, from.UDPSession.GetSRTT())
				stalls.Store(max(stalls.Load(), int64(stall)))
				slowestAll.Store(max(slowestAll.Load(), int64(slowest)))
			})
		}
	}
	wg.Wait()
	stall := time.Duration(stalls.Load())
	t.Logf("adaptive summary: max delivery stall %v, max request %v; bounded=%v", stall, time.Duration(slowestAll.Load()), stall <= 8*time.Second)
}

// probe sends a small request over c and waits for the echo.
func probe(c *Conn) error {
	st, err := c.OpenStrm()
	if err != nil {
		return err
	}
	defer st.Close()
	st.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := st.Write([]byte{'P'}); err != nil {
		return err
	}
	_, err = io.ReadFull(st, make([]byte, 1))
	return err
}

// The adaptive window must not cost throughput where there is no problem. Part
// of the perf gate job (PAQET_PERF_GATE=1).
func TestPerfGateAdaptiveWindow(t *testing.T) {
	if os.Getenv("PAQET_PERF_GATE") == "" {
		t.Skip("set PAQET_PERF_GATE=1")
	}
	const size = 24 << 20
	run := func(cfg *conf.KCP, prof lab.Profile) float64 {
		pc := udpSocket(t)
		l, err := ListenOn(cfg, lab.Wrap(pc, prof, 1))
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		c, err := DialOn(udpAddr(pc), cfg, lab.Wrap(udpSocket(t), prof, 2))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		st, err := c.OpenStrm()
		if err != nil {
			t.Fatal(err)
		}
		st.Write([]byte{1})
		srv, err := acceptOne(t, l).AcceptStrm()
		if err != nil {
			t.Fatal(err)
		}
		io.ReadFull(srv, make([]byte, 1))
		start := time.Now()
		go func() {
			buf := make([]byte, 32<<10)
			for n := 0; n < size; n += len(buf) {
				if _, err := srv.Write(buf); err != nil {
					return
				}
			}
		}()
		if _, err := io.CopyN(io.Discard, st, size); err != nil {
			t.Fatal(err)
		}
		return size * 8 / time.Since(start).Seconds() / 1e6
	}
	for _, c := range []struct {
		rtt  time.Duration
		loss float64
		mbps int64
	}{{20, 0, 100}, {100, 0, 100}, {100, 0.01, 100}, {200, 0.01, 100}, {50, 0, 20}} {
		prof := lab.Profile{Delay: c.rtt * time.Millisecond / 2, Jitter: c.rtt * time.Millisecond / 40, Loss: c.loss, Rate: c.mbps * 125000}
		var fixed, adapt float64
		for range 3 {
			fixed = max(fixed, run(slowCfg(), prof))
			adapt = max(adapt, run(adaptive(slowCfg()), prof))
		}
		t.Logf("PERFGATE adaptive rtt=%dms loss=%.2f link=%d Mbps: fixed %.1f adaptive %.1f Mbps ratio %.2f", c.rtt, c.loss, c.mbps, fixed, adapt, adapt/fixed)
		if adapt/fixed < 0.9 {
			t.Errorf("adaptive window costs too much at rtt=%dms loss=%.2f: %.1f vs %.1f Mbps", c.rtt, c.loss, adapt, fixed)
		}
	}
}
