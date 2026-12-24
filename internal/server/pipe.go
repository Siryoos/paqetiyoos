package server

import (
	"context"
	"net"
	"sync"
	"time"

	"paqet/internal/accounts"
	"paqet/internal/flog"
	"paqet/internal/pkg/buffer"
	"paqet/internal/tnet"
)

// halfCloseGrace is how long one direction may outlive the other.
const halfCloseGrace = 30 * time.Second

// meteredStrm applies the account's quota and bandwidth limit to the payload of
// a proxy stream and counts it. Protocol headers and acks are exchanged on the
// plain stream and are therefore never billed.
type meteredStrm struct {
	tnet.Strm
	ctx  context.Context
	sess *accounts.Session
}

// metered wraps strm for sess; streams without an account are not metered.
func metered(ctx context.Context, strm tnet.Strm, sess *accounts.Session) tnet.Strm {
	if sess == nil {
		return strm
	}
	return &meteredStrm{Strm: strm, ctx: ctx, sess: sess}
}

func (m *meteredStrm) Read(p []byte) (int, error) {
	if err := m.sess.CheckQuota(); err != nil {
		return 0, err
	}
	n, err := m.Strm.Read(p)
	if n > 0 {
		m.sess.AddUp(n)
		if werr := m.sess.WaitBytes(m.ctx, n); werr != nil {
			return n, werr
		}
	}
	return n, err
}

func (m *meteredStrm) Write(p []byte) (int, error) {
	if err := m.sess.WaitBytes(m.ctx, len(p)); err != nil {
		return 0, err
	}
	if err := m.sess.CheckQuota(); err != nil {
		return 0, err
	}
	n, err := m.Strm.Write(p)
	m.sess.AddDown(n)
	return n, err
}

// pipeTCP copies between the client stream and conn until both directions have
// ended, then closes both. smux has no half-close, so after the first direction
// ends the other gets a bounded grace period instead of being truncated.
func pipeTCP(ctx context.Context, strm tnet.Strm, conn net.Conn, sess *accounts.Session, dest string) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	client := metered(ctx, strm, sess)
	errChan := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Go(func() { err := buffer.CopyT(conn, client); buffer.CloseWrite(conn); errChan <- err }) // client -> target
	wg.Go(func() { err := buffer.CopyT(client, conn); buffer.CloseWrite(strm); errChan <- err }) // target -> client

	var grace <-chan time.Time
wait:
	for range 2 {
		select {
		case err := <-errChan:
			if err != nil {
				flog.Errorf("TCP stream %d failed for %s: %v", strm.SID(), dest, err)
			}
			grace = time.After(halfCloseGrace)
		case <-grace:
			flog.Debugf("TCP stream %d half-close grace elapsed; tearing down", strm.SID())
			break wait
		case <-ctx.Done():
			break wait
		}
	}
	cancel()
	conn.Close()
	strm.Close()
	wg.Wait()
}

// pipeUDP relays datagrams until either side fails or ctx ends.
func pipeUDP(ctx context.Context, strm tnet.Strm, conn net.Conn, sess *accounts.Session, dest string) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	client := metered(ctx, strm, sess)
	errChan := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Go(func() { errChan <- buffer.CopyU(conn, client) })
	wg.Go(func() { errChan <- buffer.CopyU(client, conn) })
	select {
	case err := <-errChan:
		if err != nil {
			flog.Errorf("UDP stream %d failed for %s: %v", strm.SID(), dest, err)
		}
	case <-ctx.Done():
	}
	cancel()
	conn.Close()
	strm.Close()
	wg.Wait()
}
