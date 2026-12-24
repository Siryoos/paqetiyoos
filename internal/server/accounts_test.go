package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"paqet/internal/accounts"
	"paqet/internal/conf"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

func authConf(maxStreams int) *conf.Conf {
	h := sha256.Sum256([]byte("acct-token"))
	ac := conf.Account{
		ID: "acct-1", HashSet: true, Hash: h,
		MaxStreams: maxStreams, ExpiresAt: "2030-01-01T00:00:00Z",
		Expiry:       time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		AllowedExits: []string{"de-1"},
		Allowed:      map[string]struct{}{"de-1": {}},
	}
	// TokenSHA256 is informational here; Hash is already populated.
	ac.TokenSHA256 = hex.EncodeToString(h[:])
	// Reset raw fields to avoid manager confusion (Manager uses Hash/HashSet).
	c := &conf.Conf{Role: "server", Accounts: conf.Accounts{Enabled: true, Require: true, List: []conf.Account{ac}}}
	c.Exits = []conf.Exit{
		{Tag: "de-1", Kind: "direct"},
		{Tag: "us-1", Kind: "direct"},
	}
	return c
}

func TestAuthRequiredAndSuccess(t *testing.T) {
	c := authConf(2)
	s := &Server{cfg: c}

	// Unauthenticated PTCPA must be refused with AckUnauthorized.
	cl, sv := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleStrm(context.Background(), pipeStrm{sv}, &connState{})
		sv.Close()
	}()
	if err := (&protocol.Proto{Type: protocol.PTCPA, Addr: &tnet.Addr{Host: "203.0.113.5", Port: 80}}).Write(cl); err != nil {
		t.Fatal(err)
	}
	cl.SetReadDeadline(time.Now().Add(2 * time.Second))
	var a protocol.Proto
	if err := a.Read(cl); err != nil || a.Status != protocol.AckUnauthorized {
		t.Fatalf("unauth ack %v %+v", err, a)
	}
	<-done
	cl.Close()

	// Bad token via PAUTH.
	cl, sv = net.Pipe()
	done = make(chan struct{})
	cs := &connState{conn: sv}
	go func() {
		defer close(done)
		s.handleStrm(context.Background(), pipeStrm{sv}, cs)
		sv.Close()
	}()
	if err := (&protocol.Proto{Type: protocol.PAUTH, AccountID: "acct-1", Token: "wrong"}).Write(cl); err != nil {
		t.Fatal(err)
	}
	cl.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := a.Read(cl); err != nil || a.Status != protocol.AckUnauthorized {
		t.Fatalf("bad token ack %v %+v", err, a)
	}
	<-done
	cl.Close()

	// Good token binds the connection; PEXITS is filtered to allowed exits.
	cl, sv = net.Pipe()
	done = make(chan struct{})
	cs = &connState{conn: sv}
	go func() {
		defer close(done)
		s.handleStrm(context.Background(), pipeStrm{sv}, cs)
		sv.Close()
	}()
	if err := (&protocol.Proto{Type: protocol.PAUTH, AccountID: "acct-1", Token: "acct-token"}).Write(cl); err != nil {
		t.Fatal(err)
	}
	cl.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := a.Read(cl); err != nil || a.Status != protocol.AckOK {
		t.Fatalf("good token ack %v %+v", err, a)
	}
	if cs.session() == nil || cs.session().AccountID() != "acct-1" {
		t.Fatalf("session not bound: %+v", cs.session())
	}
	<-done
	cl.Close()

	// PEXITS is a separate stream on the same connection and sees the
	// authenticated identity bound to the connection state.
	cl, sv = net.Pipe()
	done = make(chan struct{})
	go func() {
		defer close(done)
		s.handleStrm(context.Background(), pipeStrm{sv}, cs)
		sv.Close()
	}()
	if err := (&protocol.Proto{Type: protocol.PEXITS}).Write(cl); err != nil {
		t.Fatal(err)
	}
	cl.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := a.Read(cl); err != nil || a.Type != protocol.PEXITL {
		t.Fatalf("exits reply %v %+v", err, a)
	}
	if !containsStr(string(a.Body), "de-1") || containsStr(string(a.Body), "us-1") {
		t.Fatalf("exit allow-list not filtered: %s", a.Body)
	}
	<-done
	cl.Close()

	// Account stream cap.
	direct := &protocol.Proto{Type: protocol.PTCP}
	rel1, err := s.admit(cs, direct)
	if err != nil {
		t.Fatal(err)
	}
	rel2, err := s.admit(cs, direct)
	if err != nil {
		t.Fatalf("second slot: %v", err)
	}
	if _, err := s.admit(cs, direct); !errors.Is(err, accounts.ErrStreamLimit) {
		t.Fatalf("account stream cap: %v", err)
	}
	rel1()
	rel3, err := s.admit(cs, direct)
	if err != nil {
		t.Fatalf("slot not reused: %v", err)
	}
	rel2()
	rel3()
}

func TestAuthLifecycleAckCodes(t *testing.T) {
	expired := authConf(0)
	expired.Accounts.List[0].Expiry = time.Now().Add(-time.Minute)
	disabled := authConf(0)
	disabled.Accounts.List[0].Disabled = true
	for _, tc := range []struct {
		name string
		cfg  *conf.Conf
		want byte
	}{
		{"expired", expired, protocol.AckExpired},
		{"disabled", disabled, protocol.AckDisabled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{cfg: tc.cfg}
			cl, sv := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.handleStrm(context.Background(), pipeStrm{sv}, &connState{conn: sv})
				sv.Close()
			}()
			if err := (&protocol.Proto{Type: protocol.PAUTH, AccountID: "acct-1", Token: "acct-token"}).Write(cl); err != nil {
				t.Fatal(err)
			}
			cl.SetReadDeadline(time.Now().Add(2 * time.Second))
			var a protocol.Proto
			if err := a.Read(cl); err != nil || a.Status != tc.want {
				t.Fatalf("ack %v %+v want %d", err, a, tc.want)
			}
			<-done
			cl.Close()
		})
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

var _ = netip.Prefix{}

func TestAccountStateAnswersOnlyForItself(t *testing.T) {
	c := authConf(2)
	s := &Server{cfg: c}
	cs := &connState{}
	// before authentication: no answer
	cl := serveStrm(t, s, cs, protocol.Proto{Type: protocol.PACCT})
	cl.SetReadDeadline(time.Now().Add(5 * time.Second))
	var r protocol.Proto
	if err := r.Read(cl); err == nil {
		t.Fatalf("answered an unauthenticated peer: %+v", r)
	}
	if st := readAck(t, serveStrm(t, s, cs, protocol.Proto{Type: protocol.PAUTH, AccountID: "acct-1", Token: "acct-token"})); st != protocol.AckOK {
		t.Fatalf("status %d", st)
	}
	cs.session().AddUp(10)
	cs.session().AddDown(30)
	cl = serveStrm(t, s, cs, protocol.Proto{Type: protocol.PACCT})
	cl.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := r.Read(cl); err != nil || r.Type != protocol.PACCTL {
		t.Fatalf("%v %+v", err, r)
	}
	if got, want := string(r.Body), `{"up":10,"down":30,"remaining_bytes":null,"expires_at":"2030-01-01T00:00:00Z"}`; got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}
