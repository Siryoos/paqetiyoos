package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"paqet/internal/conf"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
	"paqet/internal/tnet/kcp"
)

func exitRuleServer(allowed ...string) *Server {
	acct := testAccount("a", "tok", func(a *conf.Account) {
		for _, tag := range allowed {
			if a.Allowed == nil {
				a.Allowed = map[string]struct{}{}
			}
			a.AllowedExits = append(a.AllowedExits, tag)
			a.Allowed[tag] = struct{}{}
		}
	})
	return &Server{cfg: &conf.Conf{
		Role:     "server",
		Accounts: conf.Accounts{Enabled: true, Require: true, List: []conf.Account{acct}},
		Exits: []conf.Exit{
			{Tag: "gb", Kind: "socks5", Socks: "127.0.0.1:1"},
			{Tag: "de", Kind: "direct"},
			{Tag: "any", Kind: "auto", Members: []string{"gb", "de"}},
		},
	}}
}

func authed(t *testing.T, s *Server, id, token string) *connState {
	t.Helper()
	cs := &connState{}
	if got := readAck(t, serveStrm(t, s, cs, protocol.Proto{Type: protocol.PAUTH, AccountID: id, Token: token})); got != protocol.AckOK {
		t.Fatalf("auth status %d", got)
	}
	return cs
}

// D2: PTCP, PTCPA and PUDP leave through the host's direct egress, so an
// account restricted to other exits must not be able to use them.
func TestLegacyStreamsObeyAllowedExits(t *testing.T) {
	for _, tc := range []struct {
		name    string
		allowed []string
		ok      bool
	}{
		{"unrestricted", nil, true},
		{"direct exit allowed", []string{"gb", "de"}, true},
		{"only a socks exit", []string{"gb"}, false},
		{"only an auto group", []string{"any"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := exitRuleServer(tc.allowed...)
			cs := authed(t, s, "a", "tok")
			target := echoTCP(t)

			want := protocol.AckDenied
			if tc.ok {
				want = protocol.AckOK
			}
			if got := readAck(t, serveStrm(t, s, cs, protocol.Proto{Type: protocol.PTCPA, Addr: loopback(target.Port)})); got != want {
				t.Errorf("PTCPA: status %d want %d", got, want)
			}

			udp, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			go func() {
				b := make([]byte, 64)
				for {
					n, from, err := udp.ReadFrom(b)
					if err != nil {
						return
					}
					udp.WriteTo(b[:n], from)
				}
			}()
			for name, p := range map[string]protocol.Proto{
				"PTCP": {Type: protocol.PTCP, Addr: loopback(target.Port)},
				"PUDP": {Type: protocol.PUDP, Addr: loopback(udp.LocalAddr().(*net.UDPAddr).Port)},
			} {
				cl := serveStrm(t, s, cs, p)
				cl.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 4)
				_, err := cl.Write([]byte("ping"))
				if err == nil {
					_, err = io.ReadFull(cl, buf)
				}
				if (err == nil) != tc.ok {
					t.Errorf("%s: reached target = %v, want %v (err %v)", name, err == nil, tc.ok, err)
				}
			}
		})
	}
}

// D3: whichever PAUTH wins, a connection has exactly one identity and holds
// exactly one session.
func TestConcurrentAuthBindsOnce(t *testing.T) {
	const n = 8
	var list []conf.Account
	for i := range n {
		list = append(list, testAccount(fmt.Sprintf("acct-%d", i), "tok", func(a *conf.Account) { a.MaxSessions = 1 }))
	}
	s := &Server{cfg: &conf.Conf{Accounts: conf.Accounts{Enabled: true, Require: true, List: list}}}
	for round := range 200 {
		cs := &connState{}
		var clients []net.Conn
		for range n {
			cl, sv := net.Pipe()
			clients = append(clients, cl)
			go func() {
				defer sv.Close()
				s.handleStrmState(context.Background(), pipeStrm{sv}, cs)
			}()
		}
		var wg sync.WaitGroup
		statuses := make([]byte, n)
		start := make(chan struct{})
		for i, cl := range clients {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer cl.Close()
				cl.SetDeadline(time.Now().Add(5 * time.Second))
				<-start
				p := protocol.Proto{Type: protocol.PAUTH, AccountID: fmt.Sprintf("acct-%d", i), Token: "tok"}
				var a protocol.Proto
				if p.Write(cl) != nil || a.Read(cl) != nil {
					statuses[i] = 255
					return
				}
				statuses[i] = a.Status
			}()
		}
		close(start)
		wg.Wait()
		ok := 0
		for _, st := range statuses {
			if st == protocol.AckOK {
				ok++
			}
		}
		if got := s.accountsMgr().ActiveSessions(); ok != 1 || got != 1 {
			t.Fatalf("round %d: %d identities accepted, %d sessions held, want 1 and 1", round, ok, got)
		}
		s.accountsMgr().Close(cs.session())
	}
}

// serveOn runs s on a real KCP listener over loopback UDP the way Start does.
// The returned function delivers the termination signal.
func serveOn(t *testing.T, s *Server, cfg *conf.KCP) (net.Addr, func()) {
	t.Helper()
	pc := udpSocket(t)
	ln, err := kcp.ListenOn(cfg, pc)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s.listener = ln
	go s.listen(ctx, ln)
	context.AfterFunc(ctx, func() { ln.Close() })
	return pc.LocalAddr(), cancel
}

// D4: after the termination signal an active stream runs to completion, idle
// connections do not hold up the shutdown and new streams are refused.
func TestShutdownDrainsActiveStreams(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	conns := make(chan net.Conn, 1)
	go func() {
		c, err := target.Accept()
		if err == nil {
			conns <- c
		}
	}()

	s := &Server{cfg: &conf.Conf{Role: "server"}, active: map[tnet.Conn]struct{}{}}
	addr, terminate := serveOn(t, s, testKCP())
	busy, idle := dialKCP(t, addr, testKCP()), dialKCP(t, addr, testKCP())
	if err := idle.Ping(true); err != nil {
		t.Fatal(err)
	}
	st := request(t, busy, protocol.Proto{Type: protocol.PTCPA, Addr: loopback(target.Addr().(*net.TCPAddr).Port)})
	if got := readAck(t, st); got != protocol.AckOK {
		t.Fatalf("status %d", got)
	}
	peer := <-conns
	defer peer.Close()

	terminate()
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		done <- s.Shutdown(ctx)
	}()
	time.Sleep(time.Second)

	// The active stream still works in both directions.
	st.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatalf("stream died on the termination signal: %v", err)
	}
	peer.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(peer, buf); err != nil {
		t.Fatalf("stream died on the termination signal: %v", err)
	}
	reply := make([]byte, 256<<10)
	go func() { peer.Write(reply); peer.Close() }()
	if _, err := io.ReadFull(st, reply); err != nil {
		t.Fatalf("response truncated while draining: %v", err)
	}
	st.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown waited for the full deadline although all streams had finished")
	}
}
