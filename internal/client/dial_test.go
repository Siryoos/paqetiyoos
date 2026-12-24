package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/conf"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
	tk "paqet/internal/tnet/kcp"
)

func dialSocket(t *testing.T) net.PacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc
}

func tlsKCP(c *tls.Config) *conf.KCP {
	return &conf.KCP{Mode: "fast", MTU: 1350, Sndwnd: 1024, Rcvwnd: 1024, Smuxbuf: 4 << 20, Streambuf: 2 << 20,
		Smuxkalive: 2 * time.Second, Smuxktimeout: 30 * time.Second, TLS: c}
}

func pinned(t *testing.T, pin string) *tls.Config {
	t.Helper()
	c, err := (&conf.TLS{ServerSPKISHA256: []string{pin}}).Config("client")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The whole client path over the real transport: pinned TLS, flags, PAUTH.
func TestDialAuthenticatesOverPinnedTLS(t *testing.T) {
	ts := httptest.NewTLSServer(nil) // only a source of a throwaway key pair
	defer ts.Close()
	pc := dialSocket(t)
	l, err := tk.ListenOn(tlsKCP(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: ts.TLS.Certificates}), pc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	tokens := make(chan string, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				for {
					st, err := c.AcceptStrm()
					if err != nil {
						return
					}
					go func(st tnet.Strm) {
						defer st.Close()
						var p protocol.Proto
						if p.Read(st) == nil && p.Type == protocol.PAUTH {
							tokens <- p.Token
							(&protocol.Proto{Type: protocol.PACK}).Write(st)
						}
					}(st)
				}
			}()
		}
	}()

	cfg := accountCfg(1)
	cfg.Server.Addr = pc.LocalAddr().(*net.UDPAddr)
	cfg.Transport.KCP = tlsKCP(pinned(t, conf.SPKIHash(ts.Certificate().RawSubjectPublicKeyInfo)))
	conn, err := (&timedConn{cfg: cfg}).dialOn(context.Background(), dialSocket(t))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := <-tokens; got != "secret-one" {
		t.Fatal("server did not receive the account token")
	}

	cfg.Transport.KCP = tlsKCP(pinned(t, strings.Repeat("ab", 32)))
	var re *RefusedError
	if _, err := (&timedConn{cfg: cfg}).dialOn(context.Background(), dialSocket(t)); !errors.As(err, &re) || re.Reason() != "server_key" || !re.Terminal() {
		t.Fatalf("wrong pin: err=%v", err)
	}
	if len(tokens) != 0 {
		t.Fatal("token sent to a server that failed the pin check")
	}
}

// A server that never answers must not hold up shutdown in the TLS handshake.
func TestDialCancelledDuringTLSHandshake(t *testing.T) {
	cfg := accountCfg(1)
	cfg.Server.Addr = dialSocket(t).LocalAddr().(*net.UDPAddr)
	cfg.Transport.KCP = tlsKCP(pinned(t, strings.Repeat("ab", 32)))
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	pc := dialSocket(t)
	within(t, 3*time.Second, "dial after cancel", func() {
		if _, err := (&timedConn{cfg: cfg}).dialOn(ctx, pc); !errors.Is(err, context.Canceled) {
			t.Errorf("err=%v", err)
		}
	})
	if _, err := pc.WriteTo([]byte{0}, cfg.Server.Addr); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("socket leaked: %v", err)
	}
}

// Over real KCP the message must be on the wire before the session is closed,
// even if the server never answers it.
func TestSignOffIsFlushedBeforeClose(t *testing.T) {
	pc := dialSocket(t)
	l, err := tk.ListenOn(tlsKCP(nil), pc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan protocol.PType, 8)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		for {
			st, err := c.AcceptStrm()
			if err != nil {
				return
			}
			go func() {
				var p protocol.Proto
				if p.Read(st) == nil {
					if p.Type == protocol.PAUTH {
						(&protocol.Proto{Type: protocol.PACK}).Write(st)
					}
					got <- p.Type
				}
			}()
		}
	}()
	cfg := accountCfg(1)
	cfg.Server.Addr = pc.LocalAddr().(*net.UDPAddr)
	cfg.Transport.KCP = tlsKCP(nil)
	tc := &timedConn{cfg: cfg}
	c, _ := New(cfg)
	c.pool.slots[0].dial = func(ctx context.Context) (tnet.Conn, error) { return tc.dialOn(ctx, dialSocket(t)) }
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.Close()
	for timeout := time.After(5 * time.Second); ; {
		select {
		case typ := <-got:
			if typ == protocol.PCLOSE {
				return
			}
		case <-timeout:
			t.Fatal("PCLOSE never reached the server")
		}
	}
}

// deadPath is a socket whose network can go away in both directions.
type deadPath struct {
	net.PacketConn
	dead atomic.Bool
}

func (d *deadPath) WriteTo(b []byte, a net.Addr) (int, error) {
	if d.dead.Load() {
		return len(b), nil
	}
	return d.PacketConn.WriteTo(b, a)
}

func (d *deadPath) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, err := d.PacketConn.ReadFrom(b)
		if err != nil || !d.dead.Load() {
			return n, a, err
		}
	}
}

// The transport closes a connection whose peer has gone silent. Recovery must
// act on that even while streams are open, when the ping rules alone wait for
// more than a minute and the keepalive for 30 to 60 s.
func TestSilentPathIsReplacedWhileBusy(t *testing.T) {
	skipSlow(t)
	n := newSlowNet(t, linkCfg{1024, 30 * time.Second}, 1)
	cfg := accountCfg(1)
	cfg.Server.Addr = n.addr
	cfg.Transport.KCP = n.cfg.kcp()
	tc := &timedConn{cfg: cfg}
	c, _ := New(cfg)
	t.Cleanup(func() { c.Close() })
	first := &deadPath{PacketConn: dialSocket(t)}
	var dials atomic.Int32
	s := c.pool.slots[0]
	s.dial = func(ctx context.Context) (tnet.Conn, error) {
		if dials.Add(1) == 1 {
			return tc.dialOn(ctx, first)
		}
		return tc.dialOn(ctx, dialSocket(t))
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.newStrm(context.Background()); err != nil { // keeps the session busy
		t.Fatal(err)
	}
	first.dead.Store(true)
	start := time.Now()
	for s.Recoveries.Load() == 0 {
		if time.Since(start) > 28*time.Second {
			t.Fatalf("dead path still in use after %v (state %v)", time.Since(start), s.St())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if d := time.Since(start); d < 8*time.Second {
		t.Fatalf("session given up after only %v", d)
	}
	if s.StreamsKilled.Load() != 1 || dials.Load() != 2 {
		t.Fatalf("killed=%d dials=%d", s.StreamsKilled.Load(), dials.Load())
	}
}
