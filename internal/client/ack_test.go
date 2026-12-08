package client

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"paqet/internal/conf"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
	tk "paqet/internal/tnet/kcp"
)

type smuxConn struct {
	fakeConn
	cli *smux.Session
}

func (c *smuxConn) OpenStrm() (tnet.Strm, error) {
	st, err := c.cli.OpenStream()
	if err != nil {
		return nil, err
	}
	return &tk.Strm{Stream: st}, nil
}

func newTestClient(t *testing.T, ack bool, server func(*smux.Stream)) *Client {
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
	cfg := &conf.Conf{}
	cfg.Transport.ConnectAck = ack
	return &Client{cfg: cfg, pool: &pool{slots: []*slot{{id: 1, conn: &smuxConn{cli: cli}}}}, udpPool: newUDPPool()}
}

// A pre-ack server rejects the unknown PTCPA type and closes the stream:
// the client must fail fast, not wait out the ack deadline.
func TestConnectAckAgainstOldServerFailsFast(t *testing.T) {
	c := newTestClient(t, true, func(st *smux.Stream) {
		var p protocol.Proto
		p.Read(st) // old server would log "unknown message type" here
		st.Close()
	})
	start := time.Now()
	_, err := c.TCP(context.Background(), "example.com:80")
	if err == nil {
		t.Fatal("expected error")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestConnectAckSuccessAndRefusal(t *testing.T) {
	for _, status := range []byte{0, 1} {
		c := newTestClient(t, true, func(st *smux.Stream) {
			var p protocol.Proto
			if p.Read(st) != nil || p.Type != protocol.PTCPA {
				st.Close()
				return
			}
			(&protocol.Proto{Type: protocol.PACK, Status: status}).Write(st)
		})
		strm, err := c.TCP(context.Background(), "example.com:80")
		if (err == nil) != (status == 0) {
			t.Fatalf("status %d: err=%v", status, err)
		}
		if strm != nil {
			strm.Close()
		}
	}
}

func TestLegacyModeSendsPTCP(t *testing.T) {
	got := make(chan byte, 1)
	c := newTestClient(t, false, func(st *smux.Stream) {
		var p protocol.Proto
		p.Read(st)
		got <- p.Type
	})
	strm, err := c.TCP(context.Background(), "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer strm.Close()
	if typ := <-got; typ != protocol.PTCP {
		t.Fatalf("type %d", typ)
	}
}
