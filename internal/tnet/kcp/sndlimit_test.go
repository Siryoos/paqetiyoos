package kcp

import (
	"fmt"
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

type slowResult struct {
	name                    string
	stall, slowest, silence time.Duration // delivery, small request, packets
	failed                  int           // requests not answered within 20 s
	kbit                    float64
	died                    bool
}

// runSlowLink saturates sessions over slowLink for a minute, in both directions
// and with several seeds, and sends a small request every second.
func runSlowLink(t *testing.T, what string, link lab.Profile, scfg, ccfg *conf.KCP, seeds int64) []slowResult {
	const run = 60 * time.Second
	var wg sync.WaitGroup
	results := make([]slowResult, 2*seeds)
	for i := range results {
		seed, download := int64(i/2), i%2 == 0
		cli, srv, _ := slowPairCfg(t, 10*seed+2, link, scfg, ccfg)
		from, to := cli, srv
		if download {
			from, to = srv, cli
		}
		count, gap := pumpCount(t, from, to)
		r := &results[i]
		r.name = fmt.Sprintf("seed %d download %v", seed, download)
		start := time.Now()
		wg.Go(func() {
			for ; time.Since(start) < run && !r.died; time.Sleep(time.Second) {
				t0 := time.Now()
				if probe(cli) != nil {
					r.failed++
				}
				r.slowest = max(r.slowest, time.Since(t0))
				r.died = cli.Closed() || srv.Closed()
			}
			r.stall = gap()
			r.kbit = float64(count.Load()) * 8 / time.Since(start).Seconds() / 1000
		})
		wg.Go(func() {
			var silent time.Duration
			for time.Since(start) < run && !cli.Closed() && !srv.Closed() {
				a, _ := cli.Silence()
				b, _ := srv.Silence()
				silent = max(silent, a, b)
				time.Sleep(20 * time.Millisecond)
			}
			r.silence = silent
		})
	}
	wg.Wait()
	for _, r := range results {
		t.Logf("SLOWLINK %s, %s: died %v, failed requests %d, slowest request %.1fs, delivery stall %.1fs, packet silence %.1fs, %.0f kbit/s",
			what, r.name, r.died, r.failed, r.slowest.Seconds(), r.stall.Seconds(), r.silence.Seconds(), r.kbit)
	}
	return results
}

// Hypothesis: the failures on the slow link come from the queue that a full
// send window builds. With the window bounded by the round trip time, delivery
// stalls stay below the old 8 s keepalive timeout and small requests get
// through a saturated session, in both directions.
func TestAdaptiveWindowBoundsQueue(t *testing.T) {
	t.Parallel()
	for _, r := range runSlowLink(t, "adaptive", slowLink, adaptive(slowCfg()), adaptive(slowCfg()), 4) {
		if r.died || r.failed > 0 || r.stall > 8*time.Second || r.kbit < 300 {
			t.Errorf("queue not bounded: %+v", r)
		}
	}
}

// Prints the same measurement for the default windows, the previous ones (client
// rcvwnd 512 and sndwnd 128, which also bound the queue) and for the adaptive
// window. Part of the perf gate job.
func TestPerfGateSlowLink(t *testing.T) {
	if os.Getenv("PAQET_PERF_GATE") == "" {
		t.Skip("set PAQET_PERF_GATE=1")
	}
	old := slowCfg()
	old.Rcvwnd, old.Sndwnd = 512, 128
	shallow := slowLink
	shallow.Queue = int(slowLink.Rate) / 5 // 200 ms
	for _, v := range []struct {
		what       string
		link       lab.Profile
		scfg, ccfg *conf.KCP
	}{
		{"default windows", slowLink, slowCfg(), slowCfg()},
		{"old client windows", slowLink, slowCfg(), old},
		{"adaptive", slowLink, adaptive(slowCfg()), adaptive(slowCfg())},
		{"200 ms buffer, default windows", shallow, slowCfg(), slowCfg()},
		{"200 ms buffer, adaptive", shallow, adaptive(slowCfg()), adaptive(slowCfg())},
	} {
		t.Run(v.what, func(t *testing.T) {
			t.Parallel()
			runSlowLink(t, v.what, v.link, v.scfg, v.ccfg, 4)
		})
	}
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
