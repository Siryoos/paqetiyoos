package kcp

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

// tap wraps a PacketConn, recording and optionally mutating/duplicating outgoing datagrams.
type tap struct {
	net.PacketConn
	mu   sync.Mutex
	rec  [][]byte
	mut  func(i int, b []byte) []byte // return nil to drop
	dup  bool
	sent int
}

func (t *tap) WriteTo(b []byte, a net.Addr) (int, error) {
	t.mu.Lock()
	t.rec = append(t.rec, append([]byte(nil), b...))
	i := t.sent
	t.sent++
	mut, dup := t.mut, t.dup
	t.mu.Unlock()
	out := b
	if mut != nil {
		if out = mut(i, append([]byte(nil), b...)); out == nil {
			return len(b), nil
		}
	}
	if dup {
		t.PacketConn.WriteTo(out, a)
	}
	if _, err := t.PacketConn.WriteTo(out, a); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (t *tap) recorded() [][]byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([][]byte(nil), t.rec...)
}

func blocks(t testing.TB) map[string]kcp.BlockCrypt {
	k := bytes.Repeat([]byte{7}, 16)
	aes, err := kcp.NewAESBlockCrypt(k)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := kcp.NewAESGCMCrypt(k)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]kcp.BlockCrypt{"aes-cfb-crc32": aes, "aes-128-gcm": gcm}
}

type sessPair struct {
	l       *kcp.Listener
	cli     *smux.Session
	cu      *kcp.UDPSession
	cliTap  *tap
	srvAddr string
	acc     chan *smux.Session
	guard   *replayGuard
}

func newSecPair(t *testing.T, blk kcp.BlockCrypt, guard ...*replayGuard) *sessPair {
	sraw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	craw, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ct := &tap{PacketConn: craw}
	l, err := kcp.ServeConn(blk, 0, 0, sraw)
	if err != nil {
		t.Fatal(err)
	}
	cu, err := kcp.NewConn(sraw.LocalAddr().String(), blk, 0, 0, ct)
	if err != nil {
		t.Fatal(err)
	}
	cfg := baseCfg("client")
	aplConf(cu, cfg)
	cli, _ := smux.Client(cu, smuxConf(cfg))
	sp := &sessPair{l: l, cli: cli, cu: cu, cliTap: ct, srvAddr: sraw.LocalAddr().String(), acc: make(chan *smux.Session, 8)}
	if len(guard) > 0 {
		sp.guard = guard[0]
	}
	go func() {
		for {
			su, err := l.AcceptKCP()
			if err != nil {
				return
			}
			if sp.guard != nil && !sp.guard.fresh(su.GetConv()) {
				su.Close()
				continue
			}
			c := baseCfg("server")
			aplConf(su, c)
			s, _ := smux.Server(su, smuxConf(c))
			sp.acc <- s
		}
	}()
	t.Cleanup(func() { cli.Close(); cu.Close(); l.Close() })
	return sp
}

// sendAndRead pushes payload through one stream and returns what the server read.
func (p *sessPair) sendAndRead(t *testing.T, payload []byte) []byte {
	st, err := p.cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	go func() { st.Write(payload); st.Close() }()
	var srv *smux.Session
	select {
	case srv = <-p.acc:
	case <-time.After(10 * time.Second):
		t.Fatal("no server session")
	}
	rs, err := srv.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(io.LimitReader(rs, int64(len(payload))+1))
	return got
}

// Duplicated datagrams must never duplicate or corrupt application data.
func TestDuplicatedDatagramsNoDuplicateData(t *testing.T) {
	for name, blk := range blocks(t) {
		t.Run(name, func(t *testing.T) {
			p := newSecPair(t, blk)
			p.cliTap.dup = true
			payload := make([]byte, 1<<20)
			rand.Read(payload)
			if got := p.sendAndRead(t, payload); !bytes.Equal(got, payload) {
				t.Fatalf("payload mismatch: got %d bytes want %d", len(got), len(payload))
			}
		})
	}
}

// Bit-flipped datagrams must be rejected (never delivered as data) and the transfer must still complete.
func TestTamperedDatagramsRejected(t *testing.T) {
	for name, blk := range blocks(t) {
		t.Run(name, func(t *testing.T) {
			p := newSecPair(t, blk)
			p.cliTap.mut = func(i int, b []byte) []byte {
				if i%7 == 3 && len(b) > 40 {
					b[len(b)/2] ^= 0x10
				}
				return b
			}
			payload := make([]byte, 512<<10)
			rand.Read(payload)
			if got := p.sendAndRead(t, payload); !bytes.Equal(got, payload) {
				t.Fatalf("tampered traffic corrupted the stream: got %d bytes", len(got))
			}
		})
	}
}

// Characterisation: record a whole session, then replay the captured datagrams from a
// DIFFERENT source socket. Logs whether the server re-creates the session and re-delivers
// the recorded stream. This documents a protocol-level property; see docs/SECURITY.md.
func TestCrossSessionReplayCharacterisation(t *testing.T) {
	for _, guarded := range []bool{false, true} {
		testReplay(t, guarded)
	}
}

func testReplay(t *testing.T, guarded bool) {
	for name, blk := range blocks(t) {
		t.Run(name, func(t *testing.T) {
			var p *sessPair
			if guarded {
				p = newSecPair(t, blk, newReplayGuard(0, 0))
			} else {
				p = newSecPair(t, blk)
			}
			marker := bytes.Repeat([]byte("REPLAY-MARKER-"), 2000)
			if got := p.sendAndRead(t, marker); !bytes.Equal(got, marker) {
				t.Fatal("baseline transfer failed")
			}
			time.Sleep(500 * time.Millisecond)
			rec := p.cliTap.recorded()
			atk, _ := net.ListenPacket("udp", "127.0.0.1:0")
			defer atk.Close()
			dst, _ := net.ResolveUDPAddr("udp", p.srvAddr)
			for _, d := range rec {
				atk.WriteTo(d, dst)
				time.Sleep(200 * time.Microsecond)
			}
			var replayed bool
			select {
			case s := <-p.acc:
				done := make(chan []byte, 1)
				go func() {
					rs, err := s.AcceptStream()
					if err != nil {
						done <- nil
						return
					}
					b, _ := io.ReadAll(io.LimitReader(rs, int64(len(marker))+1))
					done <- b
				}()
				select {
				case b := <-done:
					replayed = bytes.Equal(b, marker)
				case <-time.After(3 * time.Second):
				}
			case <-time.After(3 * time.Second):
			}
			t.Logf("RESULT cipher=%s guard=%v recorded_datagrams=%d cross_session_replay_redelivered_stream=%v", name, guarded, len(rec), replayed)
			if guarded && replayed {
				t.Fatal("replay guard failed to stop the replayed session")
			}
		})
	}
}

// Per-datagram nonces (12 B for GCM, 16 B for CFB) must never repeat on the wire.
func TestNoncesUnique(t *testing.T) {
	for name, blk := range blocks(t) {
		t.Run(name, func(t *testing.T) {
			p := newSecPair(t, blk)
			payload := make([]byte, 8<<20)
			rand.Read(payload)
			p.sendAndRead(t, payload)
			n := 12
			if name != "aes-128-gcm" {
				n = 16
			}
			seen := map[string]bool{}
			rec := p.cliTap.recorded()
			for _, d := range rec {
				k := string(d[:n])
				if seen[k] {
					t.Fatalf("nonce reuse in %d datagrams", len(rec))
				}
				seen[k] = true
			}
			t.Logf("RESULT cipher=%s datagrams=%d nonce_bytes=%d unique=%d", name, len(rec), n, len(seen))
		})
	}
}

// With the guard on, legitimate traffic (heavy duplication, loss) and fresh reconnects must be unaffected.
func TestReplayGuardAllowsLegitimateTraffic(t *testing.T) {
	for name, blk := range blocks(t) {
		t.Run(name, func(t *testing.T) {
			g := newReplayGuard(0, 0)
			p := newSecPair(t, blk, g)
			p.cliTap.dup = true
			p.cliTap.mut = func(i int, b []byte) []byte {
				if i%10 == 5 {
					return nil // 10% loss => retransmissions
				}
				return b
			}
			payload := make([]byte, 1<<20)
			rand.Read(payload)
			if got := p.sendAndRead(t, payload); !bytes.Equal(got, payload) {
				t.Fatal("legitimate traffic damaged by guard")
			}
			if g.Rejected != 0 {
				t.Fatalf("guard rejected %d legitimate sessions", g.Rejected)
			}
			// Reconnects: fresh client sessions to the same listener (new random conv each) are all accepted.
			for i := 0; i < 20; i++ {
				cu, err := kcp.NewConn(p.srvAddr, blk, 0, 0, nil2(t))
				if err != nil {
					t.Fatal(err)
				}
				cu.Write([]byte{1})
				select {
				case <-p.acc:
				case <-time.After(5 * time.Second):
					t.Fatalf("reconnect %d not accepted", i)
				}
				cu.Close()
			}
			if g.Rejected != 0 {
				t.Fatalf("reconnects rejected: %d", g.Rejected)
			}
		})
	}
}

func nil2(t *testing.T) net.PacketConn {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// A server restart empties the memory-only cache: replay is possible again (documented limit),
// while a legitimate client reconnecting after the restart still works.
func TestReplayGuardServerRestartIsDocumentedLimit(t *testing.T) {
	g := newReplayGuard(0, 0)
	if !g.fresh(42) || g.fresh(42) {
		t.Fatal("guard basic")
	}
	restarted := newReplayGuard(0, 0)
	if !restarted.fresh(42) {
		t.Fatal("new process must accept (cache is not persisted)")
	}
}

// Memory stays bounded when an attacker (or a very busy server) pushes far more convs than the cache holds.
func TestReplayGuardBoundedUnderExhaustion(t *testing.T) {
	g := newReplayGuard(1024, time.Hour)
	mix := func(i uint32) uint32 { return i * 2654435761 }
	for i := uint32(0); i < 200000; i++ {
		g.fresh(mix(i))
	}
	if len(g.seen) > 1024 || len(g.ring) > 1024 {
		t.Fatalf("cache grew past its bound: map=%d ring=%d", len(g.seen), len(g.ring))
	}
	// recent entries are still protected, the oldest were evicted (documented trade-off)
	if g.fresh(mix(199999)) {
		t.Fatal("recent conv should still be remembered")
	}
	if !g.fresh(0) {
		t.Fatal("oldest conv should have been evicted")
	}
}
