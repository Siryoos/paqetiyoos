package kcp

import (
	"testing"
	"time"
)

func TestReplayGuard(t *testing.T) {
	now := time.Unix(0, 0)
	g := newReplayGuard(3, time.Minute)
	g.now = func() time.Time { return now }
	if !g.fresh(1) || !g.fresh(2) {
		t.Fatal("new convs must be fresh")
	}
	if g.fresh(1) {
		t.Fatal("repeat must be rejected")
	}
	if g.Rejected != 1 {
		t.Fatal("rejected counter")
	}
	g.fresh(3)
	g.fresh(4) // evicts 1 (ring full): bounded memory
	if len(g.seen) > 3 {
		t.Fatalf("unbounded: %d", len(g.seen))
	}
	now = now.Add(2 * time.Minute)
	if !g.fresh(2) {
		t.Fatal("expired entries are forgotten")
	}
}
