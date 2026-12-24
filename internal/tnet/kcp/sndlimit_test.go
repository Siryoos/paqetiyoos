package kcp

import (
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"paqet/internal/conf"
	"paqet/internal/lab"
)

func adaptive(c *conf.KCP) *conf.KCP { c.AdaptiveSndwnd = true; return c }

func TestSndLimiterSteps(t *testing.T) {
	now := time.Now()
	l := newSndLimiter(1024)
	var una, nxt uint32
	// round sends n segments and has everything sent before them acknowledged.
	round := func(rtt, n int) int {
		una, nxt = nxt, nxt+uint32(n)
		return l.next(rtt, una, nxt, now)
	}
	step := func(rtt, n, want int) {
		t.Helper()
		if got := round(rtt, n); got != want {
			t.Fatalf("rtt %d sent %d: window %d, want %d", rtt, n, got, want)
		}
	}
	step(0, 0, 128)      // no sample yet
	step(100, 10, 128)   // the first round starts
	step(100, 10, 128)   // not used up: no reason to grow
	step(100, 128, 256)  // one doubling per round trip
	step(120, 256, 512)  //
	step(600, 512, 512)  // some queue: hold
	step(1400, 512, 256) // limit 700 ms
	step(100, 256, 288)  // careful from now on
	for range 20 {
		round(5000, 288)
	}
	step(5000, 300, sndwndMin)
	for range 100 {
		round(100, 2000)
	}
	step(100, 2000, 1024) // never above the configured size
	step(100, 0, 1024)
	step(100, 0, 1024) // idle from here
	now = now.Add(11 * time.Second)
	step(100, 0, sndwndInitial) // start again after a pause

	una, nxt = 0, 0
	l = newSndLimiter(64)
	step(100, 64, 64)
	step(100, 64, 64) // not above a small configured size
}

// While nothing is acknowledged there is no news about the link, no matter how
// much time passes or how good the last RTT looks. The window used to double on
// a timer here and filled the queue of a slow link before the first sample.
func TestSndLimiterWaitsForAcks(t *testing.T) {
	now := time.Now()
	l := newSndLimiter(1024)
	nxt := uint32(128)
	for range 50 {
		now = now.Add(100 * time.Millisecond)
		if w := l.next(400, 0, nxt, now); w != sndwndInitial {
			t.Fatalf("window %d with nothing acknowledged", w)
		}
	}
	// Part of the round is acknowledged and replaced by new segments.
	if w := l.next(400, 100, 228, now); w != sndwndInitial {
		t.Fatalf("window %d before the round is over", w)
	}
	// The end of the round shows the queue.
	if w := l.next(1800, 130, 258, now); w >= sndwndInitial {
		t.Fatalf("window %d with a long queue", w)
	}
}

// The failures on the slow link come from the queue that a full send window
// builds. With the window bounded by the round trip time, delivery
// stalls stay below the old 8 s keepalive timeout and small requests get
// through a saturated session, in both directions.
func TestAdaptiveWindowBoundsQueue(t *testing.T) {
	t.Parallel()
	const run = 60 * time.Second
	var wg sync.WaitGroup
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
				for start := time.Now(); time.Since(start) < run; time.Sleep(time.Second) {
					t0 := time.Now()
					if err := probe(cli); err != nil {
						t.Errorf("seed %d download %v: request at %v failed: %v", seed, download, t0.Sub(start), err)
						return
					}
					slowest = max(slowest, time.Since(t0))
				}
				stall, got := gap(), count.Load()
				if cli.Closed() || srv.Closed() {
					t.Errorf("seed %d download %v: live session closed", seed, download)
				}
				kbit := float64(got) * 8 / run.Seconds() / 1000
				t.Logf("seed %d download %v: longest stall %v, slowest request %v, %.0f kbit/s, srtt %d ms", seed, download, stall, slowest, kbit, from.UDPSession.GetSRTT())
				if stall > 8*time.Second {
					t.Errorf("seed %d download %v: delivery stalled for %v", seed, download, stall)
				}
				if kbit < 300 {
					t.Errorf("seed %d download %v: only %.0f kbit/s of 1000", seed, download, kbit)
				}
			})
		}
	}
	wg.Wait()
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
