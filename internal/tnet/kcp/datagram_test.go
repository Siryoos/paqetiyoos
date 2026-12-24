package kcp

import (
	"encoding/binary"
	"io"
	"math/rand"
	"testing"
	"time"

	"paqet/internal/lab"
)

// The WireGuard-over-paqet path (client forward -> smux stream -> server CopyU) relies on one datagram == one stream
// Write == one Read, with the 4 KiB read buffer used by forward/udp.go and server/udp.go. This test pins that property
// under loss, reordering jitter and tiny/odd sizes, and bursts that would coalesce if smux merged frames.
func TestDatagramBoundariesSurviveStream(t *testing.T) {
	prof := lab.Profile{Delay: 20 * time.Millisecond, Jitter: 5 * time.Millisecond, Loss: 0.02, Rate: 20 * 125000}
	p := newPair(t, baseCfg("client"), baseCfg("server"), prof, prof)
	defer p.close()

	cs, err := p.cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	cs.Write([]byte{0}) // smux opens lazily on the peer
	ss, err := p.srv.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	one := make([]byte, 1)
	io.ReadFull(ss, one)

	const n = 3000
	rng := rand.New(rand.NewSource(3))
	sizes := make([]int, n)
	go func() {
		for i := 0; i < n; i++ {
			sz := 8 + rng.Intn(1200)
			if i%97 == 0 {
				sz = 8 // tiny, would be merged first by a coalescing path
			}
			sizes[i] = sz
			b := make([]byte, sz)
			binary.BigEndian.PutUint32(b[0:4], uint32(i))
			binary.BigEndian.PutUint32(b[4:8], uint32(sz))
			for j := 8; j < sz; j++ {
				b[j] = byte(i * j)
			}
			cs.Write(b) // exactly what forward/udp.go does per datagram
			if i%50 == 49 {
				time.Sleep(time.Millisecond)
			}
		}
	}()
	buf := make([]byte, 4096) // UDPSize in internal/pkg/buffer
	ss.SetReadDeadline(time.Now().Add(60 * time.Second))
	for i := 0; i < n; i++ {
		m, err := ss.Read(buf)
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if m < 8 {
			t.Fatalf("datagram %d split: got %d bytes", i, m)
		}
		seq, sz := int(binary.BigEndian.Uint32(buf[0:4])), int(binary.BigEndian.Uint32(buf[4:8]))
		if seq != i {
			t.Fatalf("order violated: want %d got %d (reliable stream must be in order)", i, seq)
		}
		if m != sz {
			t.Fatalf("datagram %d boundary violated: read %d bytes, header says %d", i, m, sz)
		}
		for j := 8; j < sz; j++ {
			if buf[j] != byte(i*j) {
				t.Fatalf("datagram %d corrupted at %d", i, j)
			}
		}
	}
}
