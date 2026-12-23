package client

import (
	"net"
	"strings"
	"testing"

	"github.com/xtaci/smux"

	"paqet/internal/conf"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

func newAuthConn(t *testing.T, server func(*smux.Stream)) tnet.Conn {
	a, b := net.Pipe()
	srvCh := make(chan *smux.Session, 1)
	go func() { s, _ := smux.Server(b, smux.DefaultConfig()); srvCh <- s }()
	cli, _ := smux.Client(a, smux.DefaultConfig())
	srv := <-srvCh
	t.Cleanup(func() { cli.Close(); srv.Close() })
	go func() {
		for {
			st, err := srv.AcceptStream()
			if err != nil {
				return
			}
			go server(st)
		}
	}()
	return &smuxConn{cli: cli}
}

func TestSendAuthSuccessAndFailures(t *testing.T) {
	// Success: server verifies PAUTH fields and acknowledges.
	var gotID, gotToken string
	c := newAuthConn(t, func(st *smux.Stream) {
		defer st.Close()
		var p protocol.Proto
		if p.Read(st) != nil || p.Type != protocol.PAUTH {
			return
		}
		gotID, gotToken = p.AccountID, p.Token
		(&protocol.Proto{Type: protocol.PACK, Status: protocol.AckOK}).Write(st)
	})
	cfg := &conf.Conf{Account: conf.ClientAccount{ID: "acct-1", Token: "secret-one"}}
	if err := (&timedConn{cfg: cfg}).sendAuth(c); err != nil {
		t.Fatalf("sendAuth: %v", err)
	}
	if gotID != "acct-1" || gotToken != "secret-one" {
		t.Fatalf("server saw id=%q token-present=%v", gotID, gotToken != "")
	}

	// Refusals carry the server status and never leak the token.
	for _, status := range []byte{protocol.AckUnauthorized, protocol.AckDisabled, protocol.AckExpired} {
		c := newAuthConn(t, func(st *smux.Stream) {
			defer st.Close()
			var p protocol.Proto
			p.Read(st)
			(&protocol.Proto{Type: protocol.PACK, Status: status}).Write(st)
		})
		err := (&timedConn{cfg: cfg}).sendAuth(c)
		if err == nil {
			t.Fatalf("status %d must fail", status)
		}
		if strings.Contains(err.Error(), "secret-one") {
			t.Fatalf("token leaked in error: %v", err)
		}
	}

	// Legacy server: unknown PAUTH closes the stream; client must fail closed.
	c = newAuthConn(t, func(st *smux.Stream) { st.Close() })
	if err := (&timedConn{cfg: cfg}).sendAuth(c); err == nil {
		t.Fatal("legacy server must fail authentication")
	}

	// Missing token fails before opening a stream.
	if err := (&timedConn{cfg: &conf.Conf{Account: conf.ClientAccount{ID: "acct-1"}}}).sendAuth(c); err == nil {
		t.Fatal("missing token must fail")
	}
	if err := (&timedConn{cfg: &conf.Conf{}}).sendAuth(c); err != nil {
		t.Fatalf("no account must be a no-op: %v", err)
	}

}
