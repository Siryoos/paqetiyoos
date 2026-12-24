package forward

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"paqet/internal/flog"
	"paqet/internal/pkg/buffer"
)

func (f *Forward) serveTCP(ctx context.Context, listener net.Listener) {
	flog.Infof("TCP forwarder listening on %s -> %s", f.listenAddr, f.targetAddr)

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// e.g. out of file descriptors: wait instead of spinning
			flog.Warnf("TCP forwarder accept: %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(acceptRetry):
			}
			continue
		}

		go func() {
			defer conn.Close()
			f.handleTCPConn(ctx, conn)
		}()
	}
}

func (f *Forward) handleTCPConn(ctx context.Context, conn net.Conn) {
	strm, err := f.client.TCP(ctx, f.targetAddr)
	if err != nil {
		flog.Errorf("failed to establish stream for %s -> %s: %v", conn.RemoteAddr(), f.targetAddr, err)
		return
	}
	defer strm.Close()
	flog.Infof("accepted TCP connection %s -> %s", conn.RemoteAddr(), f.targetAddr)

	// Both directions are drained before teardown. The smux stream has no
	// half-close, so when one direction ends (often the client's write side) the
	// other gets a bounded grace period instead of being truncated at once.
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); err := buffer.CopyT(strm, conn); buffer.CloseWrite(strm); errCh <- err }() // client -> target
	go func() { defer wg.Done(); err := buffer.CopyT(conn, strm); buffer.CloseWrite(conn); errCh <- err }() // target -> client

	logErr := func(err error) {
		if err != nil {
			flog.Errorf("TCP stream %d failed for %s -> %s: %v", strm.SID(), conn.RemoteAddr(), f.targetAddr, err)
		}
	}
	select {
	case err := <-errCh:
		logErr(err)
	case <-ctx.Done():
	}
	grace := time.NewTimer(30 * time.Second)
	select {
	case err := <-errCh:
		logErr(err)
	case <-ctx.Done():
	case <-grace.C:
		flog.Debugf("TCP stream %d half-close grace elapsed; tearing down", strm.SID())
	}
	grace.Stop()
	conn.Close()
	strm.Close()
	wg.Wait()
}
