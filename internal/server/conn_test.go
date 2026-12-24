package server

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"paqet/internal/conf"
	"paqet/internal/protocol"
)

func requireAuthServer() *Server {
	return &Server{cfg: &conf.Conf{Role: "server", Accounts: conf.Accounts{
		Enabled: true, Require: true, List: []conf.Account{testAccount("a", "tok", nil)},
	}}}
}

// D3: a PAUTH that is still being processed when its connection ends must not
// leave a session behind.
func TestAuthAfterCloseHoldsNoSession(t *testing.T) {
	s := requireAuthServer()
	mgr := s.accountsMgr()
	cs := &connState{}
	cs.release(mgr)
	if err := cs.bind(mgr, "a", "tok"); err == nil {
		t.Fatal("bound an account to a closed connection")
	}
	if n := mgr.ActiveSessions(); n != 0 {
		t.Fatalf("%d sessions leaked", n)
	}

	addr, _ := serveOn(t, s, testKCP())
	for range 10 { // hang up without waiting for the answer
		c := dialKCP(t, addr, testKCP())
		request(t, c, protocol.Proto{Type: protocol.PAUTH, AccountID: "a", Token: "tok"})
		c.Close()
	}
	// The server notices a vanished peer through the smux keepalive timeout.
	for deadline := time.Now().Add(25 * time.Second); mgr.ActiveSessions() != 0; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d sessions leaked", mgr.ActiveSessions())
		}
	}
}

func TestRepeatedAuthOnBoundConnection(t *testing.T) {
	s := requireAuthServer()
	cs := authed(t, s, "a", "tok")
	for _, tc := range []struct {
		id, token string
		want      byte
	}{
		{"a", "tok", protocol.AckOK},
		{"a", "wrong", protocol.AckUnauthorized},
		{"b", "tok", protocol.AckDenied},
	} {
		p := protocol.Proto{Type: protocol.PAUTH, AccountID: tc.id, Token: tc.token}
		if got := readAck(t, serveStrm(t, s, cs, p)); got != tc.want {
			t.Errorf("%s/%s: status %d want %d", tc.id, tc.token, got, tc.want)
		}
	}
	if n := s.accountsMgr().ActiveSessions(); n != 1 {
		t.Fatalf("%d sessions", n)
	}
}

func TestUnauthenticatedConnectionIsClosed(t *testing.T) {
	set(t, &authTimeout, 1500*time.Millisecond)
	s := requireAuthServer()
	addr, _ := serveOn(t, s, testKCP())
	good, bad := dialKCP(t, addr, testKCP()), dialKCP(t, addr, testKCP())
	if got := readAck(t, request(t, good, protocol.Proto{Type: protocol.PAUTH, AccountID: "a", Token: "tok"})); got != protocol.AckOK {
		t.Fatalf("status %d", got)
	}
	if err := bad.Ping(true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	if err := good.Ping(true); err != nil {
		t.Fatalf("authenticated connection was closed: %v", err)
	}
	if err := bad.Ping(true); err == nil {
		t.Fatal("connection without an account survived the deadline")
	}
}

func TestUnauthenticatedStreamsAreBounded(t *testing.T) {
	s := requireAuthServer()
	addr, _ := serveOn(t, s, testKCP())
	c := dialKCP(t, addr, testKCP())
	before := statStreamsActive.Load()
	for range 3 * maxUnauthStreams { // streams that never send a header
		if _, err := c.OpenStrm(); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "streams to arrive", func() bool { return statStreamsActive.Load()-before >= maxUnauthStreams })
	time.Sleep(300 * time.Millisecond)
	if n := statStreamsActive.Load() - before; n > maxUnauthStreams {
		t.Fatalf("%d streams served without an account", n)
	}
}

func TestDrainRefusesNewStreamsAndForcesCloseAtDeadline(t *testing.T) {
	target := echoTCP(t)
	s := &Server{cfg: &conf.Conf{Role: "server"}}
	addr, terminate := serveOn(t, s, testKCP())
	c := dialKCP(t, addr, testKCP())
	p := protocol.Proto{Type: protocol.PTCPA, Addr: loopback(target.Port)}
	st := request(t, c, p)
	if got := readAck(t, st); got != protocol.AckOK {
		t.Fatalf("status %d", got)
	}
	terminate()
	eventually(t, "drain to begin", func() bool { return !s.Ready() })
	time.Sleep(100 * time.Millisecond)
	if got := readAck(t, request(t, c, p)); got != protocol.AckBusy {
		t.Fatalf("new stream while draining: status %d", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	if err := s.Shutdown(ctx); err == nil {
		t.Fatal("cutting off a stream must be reported")
	}
	if d := time.Since(start); d < 900*time.Millisecond || d > 5*time.Second {
		t.Fatalf("shutdown took %v with a 1s deadline", d)
	}
}

// Payload is counted exactly; protocol headers and acks are not.
func TestUsageCountsPayloadOnly(t *testing.T) {
	s := requireAuthServer()
	mgr := s.accountsMgr()
	cs := authed(t, s, "a", "tok")
	tcp := echoTCP(t)
	udp := echoUDP(t)
	for i, p := range []protocol.Proto{
		{Type: protocol.PTCP, Addr: loopback(tcp.Port)},
		{Type: protocol.PTCPA, Addr: loopback(tcp.Port)},
		{Type: protocol.PUDP, Addr: loopback(udp.Port)},
	} {
		cl := serveStrm(t, s, cs, p)
		if p.Type == protocol.PTCPA && readAck(t, cl) != protocol.AckOK {
			t.Fatal("dial failed")
		}
		msg := make([]byte, 1000)
		cl.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := cl.Write(msg); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(cl, msg); err != nil {
			t.Fatal(err)
		}
		cl.Close()
		want := int64(1000 * (i + 1))
		eventually(t, "counters", func() bool { return mgr.DownBytes.Load() >= want })
		if up, down := mgr.UpBytes.Load(), mgr.DownBytes.Load(); up != want || down != want {
			t.Fatalf("type %d: up=%d down=%d want %d", p.Type, up, down, want)
		}
	}
}

func echoUDP(t *testing.T) *net.UDPAddr {
	t.Helper()
	c := udpSocket(t)
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			c.WriteTo(b[:n], from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr)
}
