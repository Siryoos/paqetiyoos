package accounts

import (
	"context"
	"sync"
	"time"
)

// minBurst lets a full-size packet through even at very low rates.
const minBurst = 1500

// bucket is a token bucket holding up to one second of traffic. The zero value
// does not limit anything.
type bucket struct {
	mu     sync.Mutex
	rate   float64 // bytes per second, 0 = unlimited
	burst  float64
	tokens float64
	last   time.Time
}

// setRate changes the limit, also for callers that are already waiting.
func (b *bucket) setRate(rate float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if rate == b.rate {
		return
	}
	unlimited := b.rate == 0
	b.rate, b.burst = rate, max(rate, minBurst)
	if unlimited {
		b.tokens, b.last = b.burst, time.Now()
	}
	b.tokens = min(b.tokens, b.burst)
}

// take removes up to n tokens. If it returns 0 the caller must wait for delay.
func (b *bucket) take(n int) (taken int, delay time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rate == 0 {
		return n, 0
	}
	now := time.Now()
	b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	charge := min(float64(n), b.burst)
	if b.tokens < charge {
		return 0, time.Duration((charge - b.tokens) / b.rate * float64(time.Second))
	}
	b.tokens -= charge
	return int(charge), 0
}

func (b *bucket) wait(ctx context.Context, n int) (limited bool, err error) {
	for n > 0 {
		taken, delay := b.take(n)
		if taken > 0 {
			n -= taken
			continue
		}
		limited = true
		// Wake up regularly so that a changed limit takes effect.
		t := time.NewTimer(min(max(delay, time.Millisecond), 250*time.Millisecond))
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return limited, ctx.Err()
		}
	}
	return limited, nil
}
