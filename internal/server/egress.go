package server

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"paqet/internal/accounts"
	"paqet/internal/conf"
	"paqet/internal/flog"
	"paqet/internal/pkg/buffer"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

var (
	errDenied = errors.New("destination denied by egress policy")
	cgnat     = netip.MustParsePrefix("100.64.0.0/10")
)

var statStreamsExit atomic.Int64
var streamsOpen atomic.Int64

// denied reports whether ip must never be dialled on behalf of a client.
func (s *Server) denied(ip netip.Addr) bool {
	ip = ip.Unmap()
	if s.cfg.Egress.DenyPrivate {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || cgnat.Contains(ip) {
			return true
		}
	}
	for _, p := range s.cfg.Egress.Prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// deniedHost screens a destination as the client wrote it (before any DNS).
func (s *Server) deniedHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return s.denied(ip)
	}
	if !s.cfg.Egress.DenyPrivate {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".lan") || !strings.Contains(h, ".")
}

func (s *Server) exitByTag(tag string) *conf.Exit {
	for i := range s.cfg.Exits {
		if s.cfg.Exits[i].Tag == tag {
			return &s.cfg.Exits[i]
		}
	}
	return nil
}

// dialDirect dials from this host; the resolved address is re-checked in the
// dialer's Control hook so DNS answers cannot smuggle in a private address.
func (s *Server) dialDirect(ctx context.Context, addr string) (net.Conn, error) {
	return s.dialDirectNet(ctx, "tcp", addr)
}

func (s *Server) dialDirectNet(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 8 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		h, _, err := net.SplitHostPort(address)
		if err != nil {
			return errDenied
		}
		ip, err := netip.ParseAddr(h)
		if err != nil || s.denied(ip) {
			return errDenied
		}
		return nil
	}}
	return d.DialContext(ctx, network, addr)
}

// dialSocks performs an unauthenticated SOCKS5 CONNECT to a loopback upstream.
// The destination host is sent unresolved (ATYP domain) so name resolution
// happens at the exit, not on this host.
func dialSocks(ctx context.Context, upstream, host string, port int) (net.Conn, error) {
	d := &net.Dialer{Timeout: 4 * time.Second}
	c, err := d.DialContext(ctx, "tcp", upstream)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	fail := func(e error) (net.Conn, error) { c.Close(); return nil, e }
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	var rep [2]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return fail(err)
	}
	if rep[0] != 5 || rep[1] != 0 {
		return fail(fmt.Errorf("socks5 method refused"))
	}
	req := []byte{5, 1, 0}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			a := ip.As4()
			req = append(append(req, 1), a[:]...)
		} else {
			a := ip.As16()
			req = append(append(req, 4), a[:]...)
		}
	} else {
		if len(host) > 255 {
			return fail(errDenied)
		}
		req = append(append(req, 3, byte(len(host))), host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return fail(err)
	}
	if h[1] != 0 {
		return fail(fmt.Errorf("socks5 connect failed: rep=%d", h[1]))
	}
	var skip int
	switch h[3] {
	case 1:
		skip = 4 + 2
	case 4:
		skip = 16 + 2
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return fail(err)
		}
		skip = int(l[0]) + 2
	default:
		return fail(fmt.Errorf("socks5 bad atyp"))
	}
	if _, err := io.CopyN(io.Discard, c, int64(skip)); err != nil {
		return fail(err)
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

func (s *Server) ack(strm tnet.Strm, status byte) {
	a := protocol.Proto{Type: protocol.PACK, Status: status}
	a.Write(strm)
}

// dialVia dials through one exit; an "auto" exit walks its members starting at
// the last one that worked (health-aware failover, no shared global state
// beyond that hint) and returns the first success.
func (s *Server) dialVia(ctx context.Context, ex *conf.Exit, a *tnet.Addr) (net.Conn, error) {
	switch ex.Kind {
	case "direct":
		return s.dialDirect(ctx, a.String())
	case "socks5":
		host := a.Host
		if s.cfg.Egress.DenyPrivate || len(s.cfg.Egress.Prefixes) > 0 {
			// The upstream resolves names itself, so a rebinding name could
			// reach a private address on this host. Resolve here, validate
			// every answer, and hand the exit a literal public IP.
			var err error
			host, err = s.resolveForExit(ctx, a.Host)
			if err != nil {
				return nil, err
			}
		}
		return dialSocks(ctx, ex.Socks, host, a.Port)
	}
	n := len(ex.Members)
	if n == 0 {
		return nil, errors.New("auto exit has no members")
	}
	start := int(autoHint(ex.Tag).Load()) % n
	var last error
	for i := 0; i < n; i++ {
		m := s.exitByTag(ex.Members[(start+i)%n])
		if m == nil {
			continue
		}
		c, err := s.dialVia(ctx, m, a)
		if err == nil {
			autoHint(ex.Tag).Store(int32((start + i) % n))
			return c, nil
		}
		if errors.Is(err, errDenied) {
			return nil, err
		}
		last = err
	}
	if last == nil {
		last = errors.New("no usable member")
	}
	return nil, last
}

// resolveForExit validates a destination before handing it to an upstream that
// resolves names out of our sight. Every answer must pass the egress policy;
// the first address is returned as a literal so the exit cannot re-resolve it.
func (s *Server) resolveForExit(ctx context.Context, host string) (string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if s.denied(ip) {
			return "", errDenied
		}
		return ip.String(), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", errDenied
	}
	for _, ip := range ips {
		if s.denied(ip.Unmap()) {
			return "", errDenied
		}
	}
	return ips[0].Unmap().String(), nil
}

var autoHints sync.Map

func autoHint(tag string) *atomic.Int32 {
	v, _ := autoHints.LoadOrStore(tag, new(atomic.Int32))
	return v.(*atomic.Int32)
}

// handleTCPX serves a PTCPX stream without a bound connection state (used by
// tests and legacy callers). The real server always calls handleTCPXState.
func (s *Server) handleTCPX(ctx context.Context, strm tnet.Strm, p *protocol.Proto) {
	s.handleTCPXState(ctx, strm, p, nil)
}

// handleTCPXState serves a PTCPX stream: validate account allow-list and tag,
// screen destination, enforce account/global stream limits, dial through the
// chosen exit, and pipe.
func (s *Server) handleTCPXState(ctx context.Context, strm tnet.Strm, p *protocol.Proto, cs *connState) {
	mgr := s.accountsMgr()
	var sess *accounts.Session
	if cs != nil {
		sess = cs.session()
	}
	if mgr != nil && mgr.Enabled() && mgr.Require() && (sess == nil || !sess.Authenticated()) {
		mgr.Rejected.Add(1)
		statEgressRejected.Add(1)
		s.ack(strm, protocol.AckUnauthorized)
		return
	}
	if sess != nil && !sess.ExitAllowed(p.Tag) {
		mgr.Rejected.Add(1)
		statEgressRejected.Add(1)
		flog.Warnf("stream %d: account %q not allowed exit %q", strm.SID(), sess.AccountID(), p.Tag)
		s.ack(strm, protocol.AckDenied)
		return
	}
	ex := s.exitByTag(p.Tag)
	if ex == nil {
		statEgressRejected.Add(1)
		flog.Warnf("stream %d: unknown exit %q", strm.SID(), p.Tag)
		s.ack(strm, protocol.AckUnknown)
		return
	}
	if s.deniedHost(p.Addr.Host) {
		statEgressRejected.Add(1)
		flog.Warnf("stream %d: destination %s denied", strm.SID(), p.Addr.Host)
		s.ack(strm, protocol.AckDenied)
		return
	}
	rel, err := s.admitStream(cs)
	if err != nil {
		s.ack(strm, ackFor(err))
		return
	}
	defer rel()
	statStreamsExit.Add(1)
	conn, err := s.dialVia(ctx, ex, p.Addr)
	if err != nil {
		statDialFailures.Add(1)
		code := protocol.AckDialFailed
		if errors.Is(err, errDenied) {
			code = protocol.AckDenied
			statEgressRejected.Add(1)
		}
		flog.Errorf("stream %d exit %s: dial %s: %v", strm.SID(), ex.Tag, p.Addr, err)
		s.ack(strm, code)
		return
	}
	defer conn.Close()
	a := protocol.Proto{Type: protocol.PACK}
	if a.Write(strm) != nil {
		return
	}
	flog.Infof("accepted TCP stream %d via exit %s -> %s", strm.SID(), ex.Tag, p.Addr)
	errChan := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); err := buffer.CopyT(conn, strm); buffer.CloseWrite(conn); errChan <- err }() // client -> target
	go func() { defer wg.Done(); err := buffer.CopyT(strm, conn); buffer.CloseWrite(strm); errChan <- err }() // target -> client
	select {
	case err := <-errChan:
		if err != nil {
			flog.Errorf("TCP stream %d failed for %s: %v", strm.SID(), p.Addr, err)
		}
	case <-ctx.Done():
	}
	grace := time.NewTimer(30 * time.Second)
	select {
	case err := <-errChan:
		if err != nil {
			flog.Errorf("TCP stream %d failed for %s: %v", strm.SID(), p.Addr, err)
		}
	case <-ctx.Done():
	case <-grace.C:
		flog.Debugf("TCP stream %d half-close grace elapsed; tearing down", strm.SID())
	}
	grace.Stop()
	conn.Close()
	strm.Close()
	wg.Wait()
}
