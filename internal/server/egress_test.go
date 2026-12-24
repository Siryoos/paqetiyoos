package server

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"paqet/internal/conf"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

type pipeStrm struct{ net.Conn }

func (pipeStrm) SID() int { return 1 }

func newSrv(exits []conf.Exit, deny bool, cidrs ...string) *Server {
	c := &conf.Conf{Exits: exits, Egress: conf.Egress{DenyPrivate: deny}}
	for _, s := range cidrs {
		c.Egress.Prefixes = append(c.Egress.Prefixes, netip.MustParsePrefix(s))
	}
	return &Server{cfg: c}
}

func TestDenied(t *testing.T) {
	s := newSrv(nil, true, "198.51.100.7/32")
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.9", "169.254.169.254", "100.64.0.1", "::1", "fe80::1", "fc00::1", "0.0.0.0", "198.51.100.7", "::ffff:127.0.0.1"} {
		if !s.denied(netip.MustParseAddr(ip)) {
			t.Errorf("%s must be denied", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "2606:4700::1111", "198.51.100.8"} {
		if s.denied(netip.MustParseAddr(ip)) {
			t.Errorf("%s must be allowed", ip)
		}
	}
	for _, h := range []string{"localhost", "db.internal", "printer.local", "singlelabel", "x.localhost"} {
		if !s.deniedHost(h) {
			t.Errorf("host %s must be denied", h)
		}
	}
	if s.deniedHost("example.com") {
		t.Error("example.com must be allowed")
	}
	// policy off = v1.1 behaviour
	if newSrv(nil, false).deniedHost("127.0.0.1") {
		t.Error("deny_private=false must not deny")
	}
}

// fakeSocks is a minimal SOCKS5 upstream that records the requested host and
// then echoes.
func fakeSocks(t *testing.T) (addr string, got chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got = make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 3)
				io.ReadFull(c, b)
				c.Write([]byte{5, 0})
				h := make([]byte, 4)
				io.ReadFull(c, h)
				var host string
				switch h[3] {
				case 3:
					l := make([]byte, 1)
					io.ReadFull(c, l)
					n := make([]byte, l[0])
					io.ReadFull(c, n)
					host = string(n)
				case 1:
					n := make([]byte, 4)
					io.ReadFull(c, n)
					host = net.IP(n).String()
				}
				p := make([]byte, 2)
				io.ReadFull(c, p)
				got <- host
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String(), got
}

func TestTCPXViaSocksExit(t *testing.T) {
	for _, tc := range []struct {
		name, host, want string
		deny             bool
	}{
		// With the policy on, the exit receives a validated literal IP so it
		// cannot re-resolve a rebinding name into a private address.
		{"policy-on-literal-ip", "93.184.216.34", "93.184.216.34", true},
		// Without the policy the v1.1 behaviour is unchanged: names are
		// resolved at the exit.
		{"policy-off-hostname", "example.com", "example.com", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up, got := fakeSocks(t)
			s := newSrv([]conf.Exit{{Tag: "gb2", Kind: "socks5", Socks: up}}, tc.deny)
			cl, sv := net.Pipe()
			go s.handleProxy(context.Background(), pipeStrm{sv}, &protocol.Proto{Type: protocol.PTCPX, Tag: "gb2", Addr: &tnet.Addr{Host: tc.host, Port: 443}}, &connState{})
			var a protocol.Proto
			if err := a.Read(cl); err != nil || a.Status != protocol.AckOK {
				t.Fatalf("ack %v %+v", err, a)
			}
			select {
			case h := <-got:
				if h != tc.want {
					t.Fatalf("upstream saw %q, want %q", h, tc.want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("upstream not contacted")
			}
			cl.Write([]byte("ping"))
			buf := make([]byte, 4)
			cl.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.ReadFull(cl, buf); err != nil || string(buf) != "ping" {
				t.Fatalf("echo %v %q", err, buf)
			}
			cl.Close()
		})
	}
}

// status returns the ack for p after the stream handler has finished.
func status(t *testing.T, s *Server, p protocol.Proto) byte {
	cl, sv := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleProxy(context.Background(), pipeStrm{sv}, &p, &connState{})
	}()
	defer func() { cl.Close(); <-done }()
	var a protocol.Proto
	cl.SetReadDeadline(time.Now().Add(3 * time.Second))
	if err := a.Read(cl); err != nil {
		t.Fatal(err)
	}
	return a.Status
}

func TestTCPXRejections(t *testing.T) {
	up, _ := fakeSocks(t)
	s := newSrv([]conf.Exit{{Tag: "gb2", Kind: "socks5", Socks: up}, {Tag: "de", Kind: "direct"}}, true)
	mk := func(tag, host string) protocol.Proto {
		return protocol.Proto{Type: protocol.PTCPX, Tag: tag, Addr: &tnet.Addr{Host: host, Port: 80}}
	}
	if got := status(t, s, mk("nope", "example.com")); got != protocol.AckUnknown {
		t.Errorf("unknown exit: %d", got)
	}
	// the xray API on DE1 loopback must be unreachable through every exit
	for _, tag := range []string{"gb2", "de"} {
		for _, h := range []string{"127.0.0.1", "10.0.0.5", "localhost", "169.254.169.254"} {
			if got := status(t, s, mk(tag, h)); got != protocol.AckDenied {
				t.Errorf("%s -> %s: status %d want denied", tag, h, got)
			}
		}
	}
	// stream cap
	s.cfg.Egress.MaxStreams = 1
	s.streamsOpen.Store(1)
	if got := status(t, s, mk("gb2", "example.com")); got != protocol.AckBusy {
		t.Errorf("cap: %d", got)
	}
}

func TestDirectDialDeniesRebind(t *testing.T) {
	// a hostname resolving to loopback (localhost resolves via the resolver,
	// not the literal screen) must still be stopped by the Control hook.
	s := newSrv(nil, true)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if c, err := s.dialDirect(context.Background(), "127.0.0.1:"+port); err == nil {
		c.Close()
		t.Fatal("loopback dial must be refused")
	}
}

func TestExitList(t *testing.T) {
	s := newSrv([]conf.Exit{{Tag: "gb2", Label: "UK", Country: "GB", Kind: "socks5", Socks: "127.0.0.1:1"}}, true)
	cl, sv := net.Pipe()
	go s.handleExits(pipeStrm{sv}, nil)
	var r protocol.Proto
	cl.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := r.Read(cl); err != nil || r.Type != protocol.PEXITL {
		t.Fatalf("%v %+v", err, r)
	}
	if s := string(r.Body); !contains(s, `"gb2"`) || contains(s, "127.0.0.1") {
		t.Fatalf("list must name tags and must not leak upstream addresses: %s", s)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func TestAutoFailover(t *testing.T) {
	up, got := fakeSocks(t)
	s := newSrv([]conf.Exit{
		{Tag: "dead", Kind: "socks5", Socks: "127.0.0.1:1"}, // nothing listens
		{Tag: "live", Kind: "socks5", Socks: up},
		{Tag: "auto", Kind: "auto", Members: []string{"dead", "live"}},
	}, true)
	cl, sv := net.Pipe()
	go s.handleProxy(context.Background(), pipeStrm{sv}, &protocol.Proto{Type: protocol.PTCPX, Tag: "auto", Addr: &tnet.Addr{Host: "example.com", Port: 443}}, &connState{})
	var a protocol.Proto
	cl.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := a.Read(cl); err != nil || a.Status != protocol.AckOK {
		t.Fatalf("auto must fail over to the live member: %v %+v", err, a)
	}
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("live member not used")
	}
	if autoHint("auto").Load() != 1 {
		t.Fatal("hint should now point at the live member")
	}
	cl.Close()
}

// A stuck upstream must not keep a stream, and with it the account's session
// slot, after the client has gone.
func TestSocksHandshakeStopsWithClient(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // accepts but never answers
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if c, err := dialSocks(ctx, ln.Addr().String(), "example.com", 443); err == nil {
		c.Close()
		t.Fatal("dial through a silent upstream succeeded")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("handshake outlived its context by %v", d)
	}
}
