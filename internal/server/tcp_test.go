package server

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

type fakeStrm struct {
	net.Conn
	sid int
}

func (f *fakeStrm) SID() int { return f.sid }

// A client half-close (FIN on the request direction) must not truncate the
// response direction: the target has to see the FIN, answer, and the answer
// must reach the client before teardown.
func TestHandleTCPDrainsResponseAfterClientHalfClose(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		c, err := target.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, _ := io.ReadAll(c) // waits for the propagated FIN
		c.Write([]byte("RESPONSE:" + string(req)))
	}()

	// The stream side is a real TCP pair so the test can CloseWrite().
	sl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sl.Close()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := sl.Accept(); accepted <- c }()
	cli, err := net.Dial("tcp", sl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv := <-accepted

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{}
	go s.handleTCP(ctx, &fakeStrm{Conn: srv, sid: 1}, target.Addr().String(), false, nil)

	if _, err := cli.Write([]byte("REQUEST")); err != nil {
		t.Fatal(err)
	}
	if err := cli.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	cli.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(cli)
	if err != nil {
		t.Fatalf("response direction was not drained: %v (got %q)", err, got)
	}
	if string(got) != "RESPONSE:REQUEST" {
		t.Fatalf("got %q", got)
	}
}
