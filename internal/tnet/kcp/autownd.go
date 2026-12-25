package kcp

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"paqet/internal/flog"
	"paqet/internal/metrics"
)

// Adaptive window sizing.
//
// A KCP session can only keep `window` segments in flight per RTT, so
// throughput is capped at window*MTU/RTT. Static windows are either too small
// for long paths or waste memory on short ones. The controller sizes both
// windows from the session's own minimum smoothed RTT:
//
//	want = TargetMbps/8 * minRTT / MTU * headroom, clamped to [floor, cap]
//
// Safety properties: bounded range, change only when the target moves by more
// than 25%, at most one change per cooldown, shrink slower than grow, and
// growth is refused when the process-wide window budget is exhausted
// (memory governor). Failure mode is "keep the configured static window".
type autoCfg struct {
	TargetMbps int // 0 disables
	Max        int // segment cap per direction
	Interval   time.Duration
	Cooldown   time.Duration
}

var defaultAuto = autoCfg{Interval: 2 * time.Second, Cooldown: 10 * time.Second}

// windowBudget limits the total segments (send+recv windows) granted above the
// configured floors across all sessions in this process.
type budget struct{ left atomic.Int64 }

var globalBudget = func() *budget { b := &budget{}; b.left.Store(96 << 10); return b }() // ~130 MB of 1350B segments

func (b *budget) take(n int64) bool {
	for {
		l := b.left.Load()
		if l < n {
			return false
		}
		if b.left.CompareAndSwap(l, l-n) {
			return true
		}
	}
}
func (b *budget) give(n int64) { b.left.Add(n) }

// wantWindow is the pure sizing function (unit-tested).
func wantWindow(targetMbps int, rttMs int32, mtu, floor, max int) int {
	if targetMbps <= 0 || rttMs <= 0 || mtu <= 0 {
		return floor
	}
	payload := mtu - 24 // KCP header
	bytes := float64(targetMbps) * 1e6 / 8 * float64(rttMs) / 1000
	w := int(bytes/float64(payload)*1.25) + 1
	if w < floor {
		w = floor
	}
	if max > 0 && w > max {
		w = max
	}
	return w
}

type srtt interface{ GetSRTT() int32 }

// runAuto adapts one session until stop is closed. set applies (snd, rcv).
func runAuto(c srtt, set func(w int), mtu, floor int, a autoCfg, stop <-chan struct{}) {
	if a.TargetMbps <= 0 {
		return
	}
	cur := floor
	granted := int64(0) // segments above floor held from the budget (per direction x2)
	defer func() { globalBudget.give(granted) }()
	var minRTT int32
	var samples []int32
	var last time.Time
	t := time.NewTicker(a.Interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		r := c.GetSRTT()
		if r <= 0 {
			continue
		}
		samples = append(samples, r)
		if len(samples) > 15 { // ~30 s of history; min filter ignores queueing inflation
			samples = samples[1:]
		}
		minRTT = samples[0]
		for _, s := range samples {
			if s < minRTT {
				minRTT = s
			}
		}
		want := wantWindow(a.TargetMbps, minRTT, mtu, floor, a.Max)
		if !last.IsZero() && time.Since(last) < a.Cooldown {
			continue
		}
		if want == cur {
			continue
		}
		if want > cur && float64(want) < float64(cur)*1.25 {
			continue
		}
		if want < cur && float64(want) > float64(cur)*0.6 { // shrink only on a clear drop
			continue
		}
		delta := int64(want-cur) * 2 // both directions
		if delta > 0 {
			if !globalBudget.take(delta) {
				continue
			}
			granted += delta
		} else {
			globalBudget.give(-delta)
			granted += delta
		}
		cur = want
		set(cur)
		autoAdjustments.Add(1)
		last = time.Now()
	}
}

// startAuto wires runAuto to a kcp session; returns a stop func.
var (
	autoAdjustments atomic.Int64
	autoMetricsOnce sync.Once
)

func registerAutoMetrics() {
	autoMetricsOnce.Do(func() {
		metrics.Register(
			metrics.Gauge{Name: "paqet_autownd_adjustments_total", Help: "adaptive window changes applied", Value: func() float64 { return float64(autoAdjustments.Load()) }},
			metrics.Gauge{Name: "paqet_autownd_budget_free_segments", Help: "unallocated adaptive-window segment budget", Value: func() float64 { return float64(globalBudget.left.Load()) }},
		)
	})
}

func startAuto(s *kcp.UDPSession, mtu, sndFloor, rcvFloor int, a autoCfg, l *sndLimiter, g *retransGuard) func() {
	registerAutoMetrics()
	floor := min(sndFloor, rcvFloor)
	stop := make(chan struct{})
	var once sync.Once
	go runAuto(s, func(w int) {
		snd := max(w, sndFloor)
		if g != nil {
			g.setWnd(snd)
		}
		if l != nil { // l applies the send window within this limit
			l.max.Store(int32(snd))
			snd = 0
		}
		s.SetWindowSize(snd, max(w, rcvFloor))
		flog.Infof("autownd: session window -> %d segments (srtt %dms)", w, s.GetSRTT())
	}, mtu, floor, a, stop)
	return func() { once.Do(func() { close(stop) }) }
}
