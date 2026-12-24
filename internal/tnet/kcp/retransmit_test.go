package kcp

import (
	"encoding/binary"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

// A segment whose fast retransmission is lost as well must be sent again as soon
// as segments sent after it are acknowledged, not only after the RTO.
//
// This is what ended an upload in matrix run 51613822503. Acknowledgements for
// the quiet direction wait behind the upload, so its RTO grows to the queueing
// delay, 20 to 40 s. One segment of that direction was lost twice; keepalives
// sent after it kept being acknowledged, but nothing was delivered in order for
// longer than the 30 s keepalive timeout and the client closed a live session.
//
// The test runs two KCP state machines on a fake clock, with no randomness.
func TestLostFastRetransmitIsRepeated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			oneWay  = 200 * time.Millisecond
			tick    = 10 * time.Millisecond
			warmup  = 60 * time.Second // the queue is long until then
			queued  = 10 * time.Second // what it adds to the acknowledgements
			victim  = "victim"
			atMost  = 5 * time.Second // 2 keepalive intervals and some round trips
			pushCmd = 81
		)
		var a, b *kcp.KCP
		start := time.Now()
		ackDelay := func() time.Duration {
			if time.Since(start) < warmup {
				return oneWay + queued
			}
			return oneWay
		}
		// Timers run their callbacks in another goroutine, so every access to
		// the two state machines takes this lock; the race detector checks it.
		var mu sync.Mutex
		victimSN, sent := int64(-1), []time.Duration{}
		a = kcp.NewKCP(1, func(buf []byte, size int) {
			p := append([]byte(nil), buf[:size]...)
			for q := p; len(q) >= kcp.IKCP_OVERHEAD; {
				n := int(binary.LittleEndian.Uint32(q[20:]))
				if q[4] == pushCmd && int64(binary.LittleEndian.Uint32(q[12:])) == victimSN {
					sent = append(sent, time.Since(start))
					if len(sent) <= 2 {
						return // the first two copies are lost
					}
				}
				q = q[kcp.IKCP_OVERHEAD+n:]
			}
			time.AfterFunc(oneWay, func() {
				mu.Lock()
				defer mu.Unlock()
				b.Input(p, kcp.IKCP_PACKET_REGULAR, false)
			})
		})
		b = kcp.NewKCP(1, func(buf []byte, size int) {
			p := append([]byte(nil), buf[:size]...)
			time.AfterFunc(ackDelay(), func() {
				mu.Lock()
				defer mu.Unlock()
				a.Input(p, kcp.IKCP_PACKET_REGULAR, false)
			})
		})
		for _, k := range []*kcp.KCP{a, b} {
			k.NoDelay(0, 30, 2, 1) // mode "fast"
			k.WndSize(128, 128)
		}

		// Everything below runs in one goroutine; synctest.Wait lets the timers
		// that are due finish, so the state machines need no lock.
		var victimAt, delivered time.Duration
		next, sn := time.Duration(0), int64(0)
		buf := make([]byte, 2048)
		for time.Since(start) < warmup+90*time.Second && delivered == 0 {
			mu.Lock()
			now := time.Since(start)
			if now >= next { // a keepalive every 2 s
				msg := "nop"
				if victimSN < 0 && now >= warmup+queued+2*oneWay+time.Second {
					msg, victimSN, victimAt = victim, sn, now
				}
				a.Send([]byte(msg))
				sn++
				next += 2 * time.Second
			}
			a.Update()
			b.Update()
			for {
				n := b.Recv(buf)
				if n < 0 {
					break
				}
				if string(buf[:n]) == victim {
					delivered = time.Since(start)
				}
			}
			mu.Unlock()
			time.Sleep(tick)
			synctest.Wait()
		}
		if delivered == 0 {
			t.Fatalf("never delivered; sent at %v", sent)
		}
		for i := range sent {
			sent[i] -= victimAt
		}
		t.Logf("copies sent after %v, delivered after %v", sent, delivered-victimAt)
		if d := delivered - victimAt; d > atMost {
			t.Errorf("delivered after %v, want at most %v: the third copy waited for the RTO", d, atMost)
		}
	})
}
