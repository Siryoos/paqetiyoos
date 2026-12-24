package server

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"paqet/internal/protocol"
	"paqet/internal/tnet"
	tk "paqet/internal/tnet/kcp"
)

func sessions(t *testing.T) (cli, srv *smux.Session) {
	a, b := net.Pipe()
	var err error
	done := make(chan struct{})
	go func() { srv, err = smux.Server(b, smux.DefaultConfig()); close(done) }()
	cli, _ = smux.Client(a, smux.DefaultConfig())
	<-done
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close(); srv.Close() })
	return
}

func runAck(t *testing.T, target string) (protocol.Proto, string) {
	cli, srv := sessions(t)
	s := &Server{}
	go func() {
		st, err := srv.AcceptStream()
		if err != nil {
			return
		}
		defer st.Close()
		s.handleStrm(context.Background(), &tk.Strm{Stream: st}, &connState{})
	}()
	st, _ := cli.OpenStream()
	defer st.Close()
	host, port, _ := net.SplitHostPort(target)
	p := protocol.Proto{Type: protocol.PTCPA, Addr: mustAddr(host, port)}
	if err := p.Write(st); err != nil {
		t.Fatal(err)
	}
	st.SetReadDeadline(time.Now().Add(5 * time.Second))
	var a protocol.Proto
	if err := a.Read(st); err != nil {
		t.Fatalf("no ack: %v", err)
	}
	return a, ""
}

func mustAddr(host, port string) *tnet.Addr {
	a, _ := tnet.NewAddr(net.JoinHostPort(host, port))
	return a
}

func TestAckSuccessAndFailure(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	if a, _ := runAck(t, ln.Addr().String()); a.Type != protocol.PACK || a.Status != 0 {
		t.Fatalf("want ok ack, got %+v", a)
	}
	// closed port: dial refused -> status != 0
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := dead.Addr().String()
	dead.Close()
	if a, _ := runAck(t, addr); a.Type != protocol.PACK || a.Status == 0 {
		t.Fatalf("want failure ack, got %+v", a)
	}
}
