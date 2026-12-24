package server

import (
	"context"
	"net"
	"testing"
	"time"

	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

// The shared stream cap must cover the legacy protocol paths too, not only
// exit streams: one counter, one limit.
func TestStreamCapIsShared(t *testing.T) {
	s := newSrv(nil, true)
	s.cfg.Egress.MaxStreams = 1
	streamsOpen.Store(0)
	defer streamsOpen.Store(0)

	admit := func() (func(), bool) {
		rel, err := s.admit(&connState{}, &protocol.Proto{Type: protocol.PTCP})
		return rel, err == nil
	}
	rel, ok := admit()
	if !ok {
		t.Fatal("first stream must be admitted")
	}
	if _, ok := admit(); ok {
		t.Fatal("second stream must be refused while the slot is taken")
	}
	rel()
	if _, ok := admit(); !ok {
		t.Fatal("the slot must be reusable after release")
	}

	s.cfg.Egress.MaxStreams = 0 // historical unlimited behaviour
	for i := 0; i < 10; i++ {
		if _, ok := admit(); !ok {
			t.Fatalf("unlimited config refused stream %d", i)
		}
	}
}

// PTCPA over the cap gets an explicit busy PACK and never dials; a plain PTCP
// is dropped.
func TestLegacyStreamsRefusedAtCap(t *testing.T) {
	s := newSrv(nil, true)
	s.cfg.Egress.MaxStreams = 1
	streamsOpen.Store(1) // one slot already in use
	defer streamsOpen.Store(0)

	cl, sv := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleStrm(context.Background(), pipeStrm{sv}, &connState{})
		sv.Close()
	}()
	p := protocol.Proto{Type: protocol.PTCPA, Addr: &tnet.Addr{Host: "203.0.113.5", Port: 80}}
	if err := p.Write(cl); err != nil {
		t.Fatal(err)
	}
	cl.SetReadDeadline(time.Now().Add(2 * time.Second))
	var a protocol.Proto
	if err := a.Read(cl); err != nil || a.Status != protocol.AckBusy {
		t.Fatalf("ack %v %+v", err, a)
	}
	<-done
	cl.Close()

	cl2, sv2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		s.handleStrm(context.Background(), pipeStrm{sv2}, &connState{})
		sv2.Close()
	}()
	if err := (&protocol.Proto{Type: protocol.PTCP, Addr: &tnet.Addr{Host: "203.0.113.5", Port: 80}}).Write(cl2); err != nil {
		t.Fatal(err)
	}
	<-done2
	cl2.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := cl2.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("refused PTCP must not send data (n=%d err=%v)", n, err)
	}
	cl2.Close()
}
