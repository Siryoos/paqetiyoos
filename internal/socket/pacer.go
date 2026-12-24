package socket

import (
	"sync"
	"time"
)

// pacer spreads outgoing frames over time so that a sender running without congestion control
// (KCP nocongestion=1) cannot build a standing queue at a bottleneck smaller than its window.
// It is a virtual-clock token bucket: each frame advances `next` by size/rate; the caller sleeps only
// when it is more than `burst` ahead of real time, so short bursts (a few frames) pass unpaced.
// The rate is a global egress cap for the handle (all peers share it).
type pacer struct {
	mu    sync.Mutex
	nsPer float64 // nanoseconds per byte
	burst time.Duration
	next  time.Time
	now   func() time.Time
	sleep func(time.Duration)

	Waited time.Duration // total time spent sleeping (diagnostics)
}

func newPacer(mbps int) *pacer {
	if mbps <= 0 {
		return nil
	}
	return &pacer{nsPer: 8e3 / float64(mbps), burst: 2 * time.Millisecond, now: time.Now, sleep: time.Sleep}
}

// wait blocks until a frame of n bytes may be sent.
func (p *pacer) wait(n int) {
	if p == nil {
		return
	}
	p.mu.Lock()
	now := p.now()
	if floor := now.Add(-p.burst); p.next.Before(floor) {
		p.next = floor // idle periods do not bank unlimited credit
	}
	p.next = p.next.Add(time.Duration(float64(n) * p.nsPer))
	d := p.next.Sub(now) - p.burst
	if d > 0 {
		p.Waited += d
	}
	p.mu.Unlock()
	if d > 0 {
		p.sleep(d)
	}
}
