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
//
// A round trip is measured by acknowledgements, not by the clock: it ends when
// everything sent before its start is acknowledged. Only then does the RTT show
// what the last change of the window did. The smoothed RTT is no substitute. It
// still has its old value while the first long queue builds up, and a window
// that doubled on that schedule reached 1024 segments within 2 s, a queue of
// more than 20 s at 1 Mbit/s once KCP had sent all of it twice.
const (
	sndwndInitial = 128
	sndwndMin     = 32
	queueSlack    = 500 // ms
)

type sndLimiter struct {
	max atomic.Int32 // configured size, or what autownd has set

	wnd       int
	minRTT    int
	queued    bool // a queue has been seen: grow carefully from now on
	idleSince time.Time

	started bool
	to      uint32 // the round ends when all segments before this one are acknowledged
}

func newSndLimiter(max int) *sndLimiter {
	l := &sndLimiter{wnd: min(max, sndwndInitial)}
	l.max.Store(int32(max))
	return l
}

// next returns the window to use from now on, given the smoothed RTT in ms, the
// oldest unacknowledged segment and the next one to be sent.
func (l *sndLimiter) next(rtt int, una, nxt uint32, now time.Time) int {
	limit := int(l.max.Load())
	l.wnd = min(l.wnd, limit)
	if rtt <= 0 {
		return l.wnd
	}
	if l.minRTT == 0 || rtt < l.minRTT {
		l.minRTT = rtt
	}
	if !l.started {
		l.started, l.to = true, nxt
		return l.wnd
	}
	if nxt == l.to && una == nxt { // nothing sent, nothing outstanding
		if l.idleSince.IsZero() {
			l.idleSince = now
		} else if now.Sub(l.idleSince) > 10*time.Second {
			// The path may have changed; do not start again with a large burst.
			l.wnd, l.queued = min(l.wnd, sndwndInitial), false
		}
		return l.wnd
	}
	l.idleSince = time.Time{}
	if int32(una-l.to) < 0 {
		return l.wnd // the round is not over
	}
	used := int(nxt-l.to) >= l.wnd/2
	l.to = nxt

	high := 2*l.minRTT + queueSlack
	switch {
	case rtt > high:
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

// run applies the window to s until done is closed.
func (l *sndLimiter) run(s *kcp.UDPSession, done <-chan struct{}) {
	t := time.NewTimer(100 * time.Millisecond)
	defer t.Stop()
	cur := l.wnd
	for {
		select {
		case <-done:
			return
		case now := <-t.C:
			rtt := int(s.GetSRTT())
			una, nxt := s.SendProgress()
			if w := l.next(rtt, una, nxt, now); w != cur {
				cur = w
				s.SetWindowSize(w, 0)
			}
			// a fraction of the RTT, so that the end of a round is noticed soon
			t.Reset(time.Duration(min(max(rtt/4, 50), 250)) * time.Millisecond)
		}
	}
}
