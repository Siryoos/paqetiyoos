package kcp

import (
	"testing"
	"time"
)

func TestWantWindow(t *testing.T) {
	// 100 Mbit, 200 ms, MTU 1350: BDP = 2.5MB -> ~2360 segments with 25% headroom
	if w := wantWindow(100, 200, 1350, 512, 8192); w < 2300 || w > 2500 {
		t.Fatalf("w=%d", w)
	}
	if w := wantWindow(100, 5, 1350, 512, 8192); w != 512 { // short path stays at floor
		t.Fatalf("floor: %d", w)
	}
	if w := wantWindow(1000, 500, 1350, 512, 4096); w != 4096 { // capped
		t.Fatalf("cap: %d", w)
	}
	if w := wantWindow(0, 200, 1350, 512, 4096); w != 512 {
		t.Fatalf("disabled: %d", w)
	}
}

type fakeRTT struct{ v chan int32 }

func (f fakeRTT) GetSRTT() int32 { return <-f.v }

func TestAutoGrowsOnceThenHoldsAndReleasesBudget(t *testing.T) {
	before := globalBudget.left.Load()
	f := fakeRTT{make(chan int32)}
	var sets []int
	stop := make(chan struct{})
	done := make(chan struct{})
	a := autoCfg{TargetMbps: 100, Max: 4096, Interval: time.Millisecond, Cooldown: 50 * time.Millisecond}
	go func() { runAuto(f, func(w int) { sets = append(sets, w) }, 1350, 512, a, stop); close(done) }()
	for i := 0; i < 20; i++ {
		f.v <- 200 // steady RTT
	}
	close(stop)
	go func() {
		for {
			select {
			case f.v <- 200:
			case <-done:
				return
			}
		}
	}() // unblock a pending GetSRTT
	<-done
	if len(sets) != 1 || sets[0] < 2300 { // second tick with identical RTT must not re-apply
		t.Fatalf("sets=%v (expected a single growth, no oscillation)", sets)
	}
	if got := globalBudget.left.Load(); got != before {
		t.Fatalf("budget leak: %d -> %d", before, got)
	}
}

func TestBudgetRefusesGrowthWhenExhausted(t *testing.T) {
	b := &budget{}
	b.left.Store(100)
	if b.take(200) || b.left.Load() != 100 {
		t.Fatal("over-grant")
	}
}
