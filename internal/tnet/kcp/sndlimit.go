package kcp

import (
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

// Adaptive send window.
//
// KCP runs here without congestion control, so a sender with enough data always
// keeps a full window in flight. 1024 segments take 11 s to drain at 1 Mbit/s.
// Everything on the session, keepalives and the retransmission of a lost
// segment included, waits behind that queue, and the initial burst makes KCP
// retransmit segments that are not lost but only queued, which lengthens it.
//
// With adaptive_sndwnd the send window starts small and doubles every round
// trip while it is used up, as in slow start, until the configured size is
// reached or the round trip time shows a queue. It then shrinks to what the
// link carries. The limit is loose on purpose: a queue that is never empty costs
// no throughput, and a 100 Mbit/s link never builds one this long.
const (
	sndwndInitial = 128
	sndwndMin     = 32
	queueSlack    = 500 // ms
)

type sndLimiter struct {
	max  atomic.Int32 // configured size, or what autownd has set
	sent atomic.Int64 // full-size packets sent to the peer

	wnd       int
	minRTT    int
	queued    bool // a queue has been seen: grow carefully from now on
	idleSince time.Time
}

func newSndLimiter(max int) *sndLimiter {
	l := &sndLimiter{wnd: min(max, sndwndInitial)}
	l.max.Store(int32(max))
	return l
}

// next returns the window for the next round, given the smoothed RTT in ms and
// the packets sent in the last round.
func (l *sndLimiter) next(rtt, sent int, now time.Time) int {
	limit := int(l.max.Load())
	if rtt <= 0 {
		return l.wnd
	}
	if l.minRTT == 0 || rtt < l.minRTT {
		l.minRTT = rtt
	}
	high := 2*l.minRTT + queueSlack
	used := sent >= l.wnd/2
	switch {
	case sent > 0:
		l.idleSince = time.Time{}
	case l.idleSince.IsZero():
		l.idleSince = now
	case now.Sub(l.idleSince) > 10*time.Second:
		// The path may have changed; do not start again with a large burst.
		l.wnd, l.queued = min(l.wnd, sndwndInitial), false
	}
	switch {
	case rtt > high && sent > 0:
		l.wnd = max(l.wnd*high/rtt*9/10, l.wnd/2, sndwndMin)
		l.queued = true
	case rtt < high*3/4 && used && !l.queued:
		l.wnd *= 2
	case rtt < high*3/4 && used:
		l.wnd += max(l.wnd/8, 1)
	}
	l.wnd = min(l.wnd, limit)
	return l.wnd
}

// run applies the window to s once per round trip until done is closed.
func (l *sndLimiter) run(s *kcp.UDPSession, done <-chan struct{}) {
	t := time.NewTimer(100 * time.Millisecond)
	defer t.Stop()
	cur, last := l.wnd, l.sent.Load()
	for {
		select {
		case <-done:
			return
		case now := <-t.C:
			rtt, total := int(s.GetSRTT()), l.sent.Load()
			if w := l.next(rtt, int(total-last), now); w != cur {
				cur = w
				s.SetWindowSize(w, 0)
			}
			last = total
			t.Reset(time.Duration(min(max(rtt, 100), 1000)) * time.Millisecond)
		}
	}
}
