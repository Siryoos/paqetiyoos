package kcp

import (
	"sync"
	"time"
)

// replayGuard remembers recently accepted KCP conversation IDs. A conv is chosen at random
// by the client for every session, so seeing the same conv again for a *new* session means
// somebody re-injected captured datagrams (possibly from a spoofed source). Rejecting it is
// wire-compatible: legitimate clients of every version never reuse a conv.
//
// Bounds: at most max entries (oldest evicted first), each kept for ttl. The false-reject
// probability for an honest new session is about max/2^32 (1.5e-5 at 65536 entries).
type replayGuard struct {
	mu   sync.Mutex
	seen map[uint32]time.Time
	ring []uint32
	head int
	ttl  time.Duration
	now  func() time.Time

	Rejected uint64
}

func newReplayGuard(max int, ttl time.Duration) *replayGuard {
	if max <= 0 {
		max = 65536
	}
	if ttl <= 0 {
		ttl = time.Hour
	}
	return &replayGuard{seen: make(map[uint32]time.Time, max), ring: make([]uint32, 0, max), ttl: ttl, now: time.Now}
}

// fresh reports whether conv has not been seen within ttl, and records it.
func (g *replayGuard) fresh(conv uint32) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if t, ok := g.seen[conv]; ok && now.Sub(t) < g.ttl {
		g.Rejected++
		return false
	}
	if len(g.ring) < cap(g.ring) {
		g.ring = append(g.ring, conv)
	} else {
		delete(g.seen, g.ring[g.head])
		g.ring[g.head] = conv
		g.head = (g.head + 1) % len(g.ring)
	}
	g.seen[conv] = now
	return true
}
