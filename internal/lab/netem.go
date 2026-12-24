// Package lab provides an in-process network emulator for tests and
// benchmarks. It wraps a net.PacketConn and applies one-way delay, jitter,
// random loss and a bottleneck rate to everything written through it.
// It needs no root, pcap or tc, so it runs on any platform and in CI.
package lab

import (
	"math/rand"
	"net"
	"sync"
	"time"
)

// Profile describes one direction of an emulated link.
type Profile struct {
	Delay  time.Duration // one-way base delay
	Jitter time.Duration // uniform +/- jitter
	Loss   float64       // 0..1 random loss
	Rate   int64         // bytes/sec bottleneck, 0 = unlimited
	Queue  int           // max queued bytes at bottleneck (tail drop), 0 = 256KiB
}

// Conn applies Profile to outgoing packets of the wrapped PacketConn.
type Conn struct {
	net.PacketConn
	p    Profile
	mu   sync.Mutex
	rng  *rand.Rand
	busy time.Time // when bottleneck finishes serialising the last packet

	Sent, Dropped int64
}

func Wrap(c net.PacketConn, p Profile, seed int64) *Conn {
	if p.Queue == 0 {
		p.Queue = 256 << 10
	}
	return &Conn{PacketConn: c, p: p, rng: rand.New(rand.NewSource(seed))}
}

func (c *Conn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.Sent++
	if c.p.Loss > 0 && c.rng.Float64() < c.p.Loss {
		c.Dropped++
		c.mu.Unlock()
		return len(b), nil
	}
	now := time.Now()
	var queued time.Duration
	if c.p.Rate > 0 {
		if c.busy.Before(now) {
			c.busy = now
		}
		backlog := c.busy.Sub(now)
		if int64(backlog)*c.p.Rate/int64(time.Second) > int64(c.p.Queue) {
			c.Dropped++
			c.mu.Unlock()
			return len(b), nil
		}
		c.busy = c.busy.Add(time.Duration(int64(len(b)) * int64(time.Second) / c.p.Rate))
		queued = c.busy.Sub(now)
	}
	d := c.p.Delay + queued
	if c.p.Jitter > 0 {
		d += time.Duration((c.rng.Float64()*2 - 1) * float64(c.p.Jitter))
	}
	c.mu.Unlock()
	if d <= 0 {
		return c.PacketConn.WriteTo(b, addr)
	}
	cp := append([]byte(nil), b...)
	time.AfterFunc(d, func() { c.PacketConn.WriteTo(cp, addr) })
	return len(b), nil
}
