package socket

import (
	"testing"
	"time"
)

func TestPacerRate(t *testing.T) {
	p := newPacer(20) // 20 Mbit/s
	var clock time.Time = time.Unix(1000, 0)
	p.now = func() time.Time { return clock }
	p.sleep = func(d time.Duration) { clock = clock.Add(d) } // virtual time: sleeping advances the clock
	start := clock
	const frames, size = 4000, 1350
	for i := 0; i < frames; i++ {
		p.wait(size)
	}
	el := clock.Sub(start).Seconds()
	got := float64(frames*size*8) / el / 1e6
	if got < 19 || got > 21.2 { // burst credit makes it marginally faster than nominal
		t.Fatalf("paced rate %.2f Mbit/s, want ~20", got)
	}
}

func TestPacerDisabledAndIdleCredit(t *testing.T) {
	if newPacer(0) != nil {
		t.Fatal("0 must disable")
	}
	var nilP *pacer
	nilP.wait(1500) // must not panic
	p := newPacer(10)
	clock := time.Unix(0, 0)
	p.now = func() time.Time { return clock }
	slept := time.Duration(0)
	p.sleep = func(d time.Duration) { slept += d; clock = clock.Add(d) }
	clock = clock.Add(time.Hour) // long idle must not allow an unbounded burst afterwards
	for i := 0; i < 100; i++ {
		p.wait(1500)
	}
	if slept < 100*time.Millisecond {
		t.Fatalf("idle credit not bounded: slept only %v for 150 kB at 10 Mbit/s", slept)
	}
}
