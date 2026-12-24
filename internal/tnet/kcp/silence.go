package kcp

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// A connection is dead when nothing at all arrives from its peer. That is
// noticed much sooner than the smux keepalive timeout, which has to tolerate
// loss on slow links: there in-order delivery can stall for more than 10 s
// while packets and acknowledgements keep arriving.
//
// A live peer is never silent for long, because our own keepalives make it send
// acknowledgements. The limits are 5 and 6 keepalive intervals, but at least:
var (
	// takeoverSilence allows a new session of the account to replace this one.
	takeoverSilence = 10 * time.Second
	// silenceTimeout closes the connection.
	silenceTimeout = 12 * time.Second
)

// peerActivity wraps a packet conn and records when each registered peer was
// last heard from. It looks at raw packets, before they are authenticated, so
// it may only be used to declare a peer dead, never to prove that it is alive.
type peerActivity struct {
	net.PacketConn
	peers sync.Map // netip.AddrPort -> *lastHeard
	sends sync.Map // netip.AddrPort -> *sndLimiter, adaptive_sndwnd only
}

// lastHeard is the time of the last packet, as nanoseconds since epoch (a
// monotonic clock); 0 = nothing heard yet.
type lastHeard struct{ at atomic.Int64 }

var epoch = time.Now()

func (l *lastHeard) touch() { l.at.Store(int64(time.Since(epoch))) }

// silence returns the time since the last packet. It is 0 until the first one:
// a new connection may have to wait behind the backlog of an older one, and the
// handshake and keepalive timeouts cover a server that never answers.
func (l *lastHeard) silence() time.Duration {
	at := l.at.Load()
	if at == 0 {
		return 0
	}
	return time.Since(epoch) - time.Duration(at)
}

// minDataPacket separates data from acknowledgements when counting packets.
const minDataPacket = 500

func (p *peerActivity) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) >= minDataPacket {
		if l, ok := p.sends.Load(peerKey(addr)); ok {
			l.(*sndLimiter).sent.Add(1)
		}
	}
	return p.PacketConn.WriteTo(b, addr)
}

func peerKey(a net.Addr) netip.AddrPort {
	u, ok := a.(*net.UDPAddr)
	if !ok || u == nil {
		return netip.AddrPort{}
	}
	ap := u.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func (p *peerActivity) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := p.PacketConn.ReadFrom(b)
	if err == nil {
		if l, ok := p.peers.Load(peerKey(addr)); ok {
			l.(*lastHeard).touch()
		}
	}
	return n, addr, err
}

// watch starts recording addr. A newer connection from the same address takes
// the record over, and forget then leaves it alone.
func (p *peerActivity) watch(addr net.Addr) (l *lastHeard, forget func()) {
	l = new(lastHeard)
	key := peerKey(addr)
	p.peers.Store(key, l)
	return l, func() { p.peers.CompareAndDelete(key, l) }
}

// closeWhenSilent closes c once its peer has been silent for limit, and returns
// when that has happened or done is closed.
func closeWhenSilent(c *Conn, limit time.Duration, done <-chan struct{}) {
	t := time.NewTimer(limit)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		left := limit - c.heard.silence()
		if left <= 0 {
			statSilentClosed.Add(1)
			c.Close()
			return
		}
		t.Reset(left)
	}
}

// Silence returns for how long nothing has been received from the peer, and
// whether that is long enough to give its place to a new session.
func (c *Conn) Silence() (d time.Duration, replaceable bool) {
	if c.heard == nil {
		return 0, false
	}
	d = c.heard.silence()
	return d, d >= c.takeoverAfter
}
