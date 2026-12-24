package kcp

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"paqet/internal/conf"
	"paqet/internal/tnet"
)

// tlsConfigs returns a server and a matching pinned client configuration.
func tlsConfigs(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	ts := httptest.NewTLSServer(nil) // only a source of a throwaway key pair
	defer ts.Close()
	server = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: ts.TLS.Certificates}
	pin := conf.TLS{ServerSPKISHA256: []string{conf.SPKIHash(ts.Certificate().RawSubjectPublicKeyInfo)}}
	client, err := pin.Config("client")
	if err != nil {
		t.Fatal(err)
	}
	return server, client
}

func shortHandshakes(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 3 * time.Second
	t.Cleanup(func() { handshakeTimeout = old })
}

func withTLS(c *conf.KCP, t *tls.Config) *conf.KCP { c.TLS = t; return c }

func udpSocket(t *testing.T) net.PacketConn {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func listenUDP(t *testing.T, cfg *conf.KCP) (tnet.Listener, *net.UDPAddr) {
	t.Helper()
	pc := udpSocket(t)
	l, err := ListenOn(cfg, pc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, pc.LocalAddr().(*net.UDPAddr)
}

// echoServer echoes every stream of every connection.
func echoServer(l tnet.Listener) {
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
				go io.Copy(st, st)
			}
		}()
	}
}

func checkEcho(t *testing.T, st io.ReadWriteCloser) {
	t.Helper()
	defer st.Close()
	msg := make([]byte, 256<<10)
	rand.Read(msg)
	go st.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("payload corrupted")
	}
}

func TestTLSRoundTripWithPin(t *testing.T) {
	srv, cli := tlsConfigs(t)
	l, addr := listenUDP(t, withTLS(baseCfg("server"), srv))
	go echoServer(l)
	c, err := DialOn(addr, withTLS(baseCfg("client"), cli), udpSocket(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	st, err := c.OpenStrm()
	if err != nil {
		t.Fatal(err)
	}
	checkEcho(t, st)
}

func TestTLSRejectsWrongPin(t *testing.T) {
	srv, _ := tlsConfigs(t)
	l, addr := listenUDP(t, withTLS(baseCfg("server"), srv))
	go echoServer(l)
	other := conf.TLS{ServerSPKISHA256: []string{strings.Repeat("ab", 32)}}
	cli, err := other.Config("client")
	if err != nil {
		t.Fatal(err)
	}
	c, err := DialOn(addr, withTLS(baseCfg("client"), cli), udpSocket(t))
	if err == nil {
		c.Close()
		t.Fatal("a server with an unpinned key must be refused")
	}
	if !errors.Is(err, conf.ErrPinMismatch) {
		t.Fatalf("unexpected error: %v", err)
	}
}

// A peer that never speaks TLS must neither delay other clients nor reach the
// application, and it must be dropped once the handshake times out.
func TestTLSSilentPeerDoesNotBlockAccept(t *testing.T) {
	shortHandshakes(t)

	srv, cli := tlsConfigs(t)
	l, addr := listenUDP(t, withTLS(baseCfg("server"), srv))
	go echoServer(l)
	for range 5 {
		silent, err := kcp.NewConn(addr.String(), nil, 0, 0, udpSocket(t))
		if err != nil {
			t.Fatal(err)
		}
		defer silent.Close()
		aplConf(silent, baseCfg("client"))
		silent.Write([]byte{0x16}) // opens the KCP session, then nothing
	}
	time.Sleep(300 * time.Millisecond)

	start := time.Now()
	c, err := DialOn(addr, withTLS(baseCfg("client"), cli), udpSocket(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("handshake was delayed by silent peers: %v", d)
	}
	slots := l.(*Listener).handshakes
	if len(slots) == 0 {
		t.Fatal("silent peers should be holding handshake slots")
	}
	for deadline := time.Now().Add(10 * time.Second); len(slots) > 0; {
		if time.Now().After(deadline) {
			t.Fatalf("%d handshake slots still held after the timeout", len(slots))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestTLSHandshakesAreBounded(t *testing.T) {
	shortHandshakes(t)
	srv, cli := tlsConfigs(t)
	l, addr := listenUDP(t, withTLS(baseCfg("server"), srv))
	go echoServer(l)
	slots := l.(*Listener).handshakes
	for range cap(slots) {
		slots <- struct{}{}
	}
	before := statHandshakeRejected.Load()
	dialed := make(chan error, 1)
	go func() {
		c, err := DialOn(addr, withTLS(baseCfg("client"), cli), udpSocket(t))
		if err == nil {
			defer c.Close()
		}
		dialed <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); statHandshakeRejected.Load() == before; {
		if time.Now().After(deadline) {
			t.Fatal("connection over the handshake limit was not rejected")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := <-dialed; err == nil {
		t.Fatal("the rejected connection must not complete")
	}
}

// With TLS off both roles must interoperate with older releases, which put smux
// directly on the KCP session.
func TestPlainTransportInteroperatesWithOlderReleases(t *testing.T) {
	t.Run("old client", func(t *testing.T) {
		l, addr := listenUDP(t, baseCfg("server"))
		go echoServer(l)
		cu, err := kcp.NewConn(addr.String(), nil, 0, 0, udpSocket(t))
		if err != nil {
			t.Fatal(err)
		}
		defer cu.Close()
		aplConf(cu, baseCfg("client"))
		sess, err := smux.Client(cu, smuxConf(baseCfg("client")))
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()
		st, err := sess.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		checkEcho(t, st)
	})
	t.Run("old server", func(t *testing.T) {
		pc := udpSocket(t)
		l, err := kcp.ServeConn(nil, 0, 0, pc)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			su, err := l.AcceptKCP()
			if err != nil {
				return
			}
			aplConf(su, baseCfg("server"))
			sess, err := smux.Server(su, smuxConf(baseCfg("server")))
			if err != nil {
				return
			}
			for {
				st, err := sess.AcceptStream()
				if err != nil {
					return
				}
				go io.Copy(st, st)
			}
		}()
		c, err := DialOn(pc.LocalAddr().(*net.UDPAddr), baseCfg("client"), udpSocket(t))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		st, err := c.OpenStrm()
		if err != nil {
			t.Fatal(err)
		}
		checkEcho(t, st)
	})
}

func TestListenerCloseUnblocksPendingConnection(t *testing.T) {
	l, addr := listenUDP(t, baseCfg("server"))
	cu, err := kcp.NewConn(addr.String(), nil, 0, 0, udpSocket(t))
	if err != nil {
		t.Fatal(err)
	}
	defer cu.Close()
	cu.Write([]byte{1})
	time.Sleep(300 * time.Millisecond) // the session now waits for Accept
	l.Close()
	errc := make(chan error, 1)
	go func() {
		for {
			if _, err := l.Accept(); err != nil {
				errc <- err
				return
			}
		}
	}()
	select {
	case <-errc:
	case <-time.After(5 * time.Second):
		t.Fatal("Accept did not return after Close")
	}
}
