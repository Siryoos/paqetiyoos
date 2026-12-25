package server

import (
	"context"
	"crypto/sha256"
	"io"
	"net"
	"testing"
	"time"

	"paqet/internal/conf"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
	"paqet/internal/tnet/kcp"
)

func testKCP() *conf.KCP {
	return &conf.KCP{Mode: "fast3", MTU: 1350, Rcvwnd: 1024, Sndwnd: 1024, Smuxbuf: 4 << 20, Streambuf: 2 << 20,
		Smuxkalive: 2 * time.Second, Smuxktimeout: 8 * time.Second}
}

func udpSocket(t *testing.T) net.PacketConn {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func dialKCP(t *testing.T, addr net.Addr, cfg *conf.KCP) tnet.Conn {
	t.Helper()
	c, err := kcp.DialOn(addr.(*net.UDPAddr), cfg, udpSocket(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func testAccount(id, token string, mod func(*conf.Account)) conf.Account {
	a := conf.Account{ID: id, Hash: sha256.Sum256([]byte(token)), HashSet: true}
	if mod != nil {
		mod(&a)
	}
	return a
}

// request opens a stream, sends p and returns the stream.
func request(t *testing.T, c tnet.Conn, p protocol.Proto) tnet.Strm {
	t.Helper()
	st, err := c.OpenStrm()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Write(st); err != nil {
		t.Fatal(err)
	}
	return st
}

func readAck(t *testing.T, r net.Conn) byte {
	t.Helper()
	r.SetReadDeadline(time.Now().Add(10 * time.Second)) // PAUTH may be held at the session limit
	defer r.SetReadDeadline(time.Time{})
	var a protocol.Proto
	if err := a.Read(r); err != nil || a.Type != protocol.PACK {
		t.Fatalf("no ack: %v %+v", err, a)
	}
	return a.Status
}

// serveStrm runs p through the stream handler on a fresh pipe and returns the
// client end. The server end is closed when the handler returns.
func serveStrm(t *testing.T, s *Server, cs *connState, p protocol.Proto) net.Conn {
	t.Helper()
	cl, sv := net.Pipe()
	t.Cleanup(func() { cl.Close() })
	go func() {
		defer sv.Close()
		s.handleStrm(context.Background(), pipeStrm{sv}, cs)
	}()
	if err := p.Write(cl); err != nil {
		t.Fatal(err)
	}
	return cl
}

func echoTCP(t *testing.T) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

func loopback(port int) *tnet.Addr { return &tnet.Addr{Host: "127.0.0.1", Port: port} }

// set changes a package variable for the duration of a test. Call it before
// starting a server so that it is restored after the server has stopped.
func set[T any](t *testing.T, v *T, to T) {
	t.Helper()
	old := *v
	*v = to
	t.Cleanup(func() { *v = old })
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !f(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
	}
}
