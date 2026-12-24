package server

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/conf"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
	"paqet/internal/tnet/kcp"
)

func oneSlotServer() *Server {
	one := func(a *conf.Account) { a.MaxSessions = 1 }
	return &Server{cfg: &conf.Conf{Role: "server", Accounts: conf.Accounts{
		Enabled: true, Require: true, List: []conf.Account{testAccount("a", "tok", one), testAccount("b", "tok", one)},
	}}}
}

func slotKCP() *conf.KCP {
	c := testKCP()
	c.Smuxktimeout = 30 * time.Second
	return c
}

func login(t *testing.T, c tnet.Conn, id string) byte {
	t.Helper()
	st := request(t, c, protocol.Proto{Type: protocol.PAUTH, AccountID: id, Token: "tok"})
	defer st.Close()
	return readAck(t, st)
}

// cutConn is a socket whose network can be cut off.
type cutConn struct {
	net.PacketConn
	cut atomic.Bool
}

func (c *cutConn) WriteTo(b []byte, a net.Addr) (int, error) {
	if c.cut.Load() {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, a)
}

func TestSignOffFreesTheSlot(t *testing.T) {
	s := oneSlotServer()
	addr, _ := serveOn(t, s, slotKCP())
	target := echoTCP(t)
	proxy := protocol.Proto{Type: protocol.PTCPA, Addr: loopback(target.Port)}

	// Without an account the message has no effect and gets no answer.
	c := dialKCP(t, addr, slotKCP())
	st := request(t, c, protocol.Proto{Type: protocol.PCLOSE})
	st.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(st, make([]byte, 1)); err != io.EOF {
		t.Fatalf("PCLOSE before PAUTH: %v, want EOF", err)
	}

	for round := range 5 {
		if got := login(t, c, "a"); got != protocol.AckOK {
			t.Fatalf("round %d: status %d", round, got)
		}
		if got := readAck(t, request(t, c, proxy)); got != protocol.AckOK {
			t.Fatalf("round %d: proxy status %d", round, got)
		}
		if got := readAck(t, request(t, c, protocol.Proto{Type: protocol.PCLOSE})); got != protocol.AckOK {
			t.Fatalf("round %d: sign-off status %d", round, got)
		}
		if n := s.accountsMgr().ActiveSessions(); n != 0 {
			t.Fatalf("round %d: %d sessions held after the sign-off was confirmed", round, n)
		}
		if round == 0 {
			if got := readAck(t, request(t, c, proxy)); got != protocol.AckBusy {
				t.Fatalf("new stream after sign-off: status %d", got)
			}
			if got := login(t, c, "a"); got != protocol.AckUnauthorized {
				t.Fatalf("login after sign-off: status %d", got)
			}
			eventually(t, "the open stream to be ended", func() bool { return s.streamsOpen.Load() == 0 })
		}
		c.Close()
		c = dialKCP(t, addr, slotKCP())
	}
}

func TestVanishedClientIsReplaced(t *testing.T) {
	t.Parallel()
	s := oneSlotServer()
	mgr := s.accountsMgr()
	addr, _ := serveOn(t, s, slotKCP())
	sock := &cutConn{PacketConn: udpSocket(t)}
	lost, err := kcp.DialOn(addr.(*net.UDPAddr), slotKCP(), sock)
	if err != nil {
		t.Fatal(err)
	}
	defer lost.Close()
	other, next := dialKCP(t, addr, slotKCP()), dialKCP(t, addr, slotKCP())
	if a, b := login(t, lost, "a"), login(t, other, "b"); a != protocol.AckOK || b != protocol.AckOK {
		t.Fatalf("status %d, %d", a, b)
	}
	sock.cut.Store(true)
	start := time.Now()
	for login(t, next, "a") != protocol.AckOK {
		if time.Since(start) > 20*time.Second {
			t.Fatal("the slot of a vanished client is still held")
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("slot available after %v", time.Since(start))
	if time.Since(start) < 8*time.Second {
		t.Error("replaced too early")
	}
	if mgr.Replaced.Load() != 1 || mgr.ActiveSessions() != 2 {
		t.Errorf("%d replaced, %d sessions", mgr.Replaced.Load(), mgr.ActiveSessions())
	}
	if err := other.Ping(true); err != nil {
		t.Errorf("session of another account: %v", err)
	}
}

// Two devices share one slot: the first keeps it however often the second asks.
func TestLiveDevicesDoNotFlap(t *testing.T) {
	t.Parallel()
	s := oneSlotServer()
	addr, _ := serveOn(t, s, slotKCP())
	first, second := dialKCP(t, addr, slotKCP()), dialKCP(t, addr, slotKCP())
	if got := login(t, first, "a"); got != protocol.AckOK {
		t.Fatalf("status %d", got)
	}
	want := byte(protocol.AckBusy)
	for start := time.Now(); time.Since(start) < 25*time.Second; time.Sleep(250 * time.Millisecond) {
		if got := login(t, second, "a"); got != want {
			t.Fatalf("second device: status %d after %v", got, time.Since(start))
		}
	}
	if first.Closed() || s.accountsMgr().Replaced.Load() != 0 {
		t.Fatal("a live session was replaced")
	}
	if err := first.Ping(true); err != nil {
		t.Fatal(err)
	}
}
