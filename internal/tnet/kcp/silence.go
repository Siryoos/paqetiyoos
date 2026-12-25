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
	// silenceSuppress stops sending bulk data packets once a peer has been
	// silent this long, while small control, ACK and keepalive packets continue.
	// Without it, a vanished peer keeps dumping full-window retransmission
	// storms into a shared bottleneck until silenceTimeout.
	silenceSuppress = 3 * time.Second
)

// peerActivity wraps a packet conn and records when each registered peer was
// last heard from. It looks at raw packets, before they are authenticated, so
// it may only be used to declare a peer dead, never to prove that it is alive.
type peerActivity struct {
	net.PacketConn
	peers sync.Map // netip.AddrPort -> *lastHeard
	sends sync.Map // netip.AddrPort -> *sndLimiter, adaptive_sndwnd only
	paces sync.Map // netip.AddrPort -> *retransGuard
}

// lastHeard is the time of the last packet, as nanoseconds since epoch (a
// monotonic clock); 0 = nothing heard yet.
type lastHeard struct {
	at            atomic.Int64
	suppressAfter time.Duration
}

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

// retransGuard stops KCP (with nocwnd=1) from multiplying a single full send
// window into multiple duplicate RTO waves inside a deep slow-link queue.
// kcp-go blocks WriteBuffers once WaitSnd >= snd_wnd, so writes beyond the
// first window (initDebt) only return as earlier segments are acknowledged.
// Credit starts at 1.25*snd_wnd and refills at 1.35x newly accepted bytes
// (scaled for FEC parity). It only caps excess retransmissions once SRTT
// reaches retransGuardSRTTMs (indicating a multi-second standing queue, never
// shallow-buffer LAN/WAN/satellite paths). While credit is empty on a live
// bloated path, incoming peer packets (ACKs) clock recovery credit up to
// recoveryCap so real lost segments still retransmit promptly.
type retransGuard struct {
	mu          sync.Mutex
	srtt        func() int32
	mtu         int64
	maxCredit   int64
	recoveryCap int64
	refillNum   int64 // numerator over 100
	initDebt    int64
	credit      int64
	lastTrickle time.Time
}

const (
	retransGuardSRTTMs = 1200
	trickleInterval    = 200 * time.Millisecond
)

func newRetransGuard(srtt func() int32, mtu, sndwnd, dshard, pshard int) *retransGuard {
	m := int64(max(mtu, 576))
	wndBytes := int64(max(sndwnd, 32)) * m
	maxCredit := wndBytes * 5 / 4
	refillNum := int64(135)
	if dshard > 0 && pshard > 0 {
		refillNum = refillNum * int64(dshard+pshard) / int64(dshard)
	}
	return &retransGuard{
		srtt:        srtt,
		mtu:         m,
		maxCredit:   maxCredit,
		recoveryCap: min(64*m, maxCredit/4),
		refillNum:   refillNum,
		initDebt:    wndBytes,
		credit:      maxCredit,
	}
}

func (g *retransGuard) setWnd(sndwnd int) {
	g.mu.Lock()
	wndBytes := int64(max(sndwnd, 32)) * g.mtu
	g.maxCredit = wndBytes * 5 / 4
	g.recoveryCap = min(64*g.mtu, g.maxCredit/4)
	if g.credit > g.maxCredit {
		g.credit = g.maxCredit
	}
	g.mu.Unlock()
}

func (g *retransGuard) onWrite(n int) {
	if n <= 0 {
		return
	}
	g.mu.Lock()
	rem := int64(n)
	if g.initDebt > 0 {
		take := min(g.initDebt, rem)
		g.initDebt -= take
		rem -= take
	}
	if rem > 0 {
		g.credit = min(g.maxCredit, g.credit+rem*g.refillNum/100)
	}
	g.mu.Unlock()
}

func (g *retransGuard) onRecv() {
	g.mu.Lock()
	if g.credit < g.recoveryCap {
		g.credit = min(g.recoveryCap, g.credit+g.mtu)
	}
	g.mu.Unlock()
}

func (g *retransGuard) allow(n int) bool {
	g.mu.Lock()
	if g.credit >= int64(n) {
		g.credit -= int64(n)
		g.mu.Unlock()
		return true
	}
	srttFn := g.srtt
	g.mu.Unlock()
	if srttFn != nil && srttFn() < retransGuardSRTTMs {
		return true
	}
	g.mu.Lock()
	now := time.Now()
	ok := g.lastTrickle.IsZero() || now.Sub(g.lastTrickle) >= trickleInterval
	if ok {
		g.lastTrickle = now
	}
	g.mu.Unlock()
	return ok
}

func (p *peerActivity) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) >= minDataPacket {
		key := peerKey(addr)
		if l, ok := p.peers.Load(key); ok {
			lh := l.(*lastHeard)
			if lh.suppressAfter > 0 && lh.silence() >= lh.suppressAfter {
				return len(b), nil
			}
		}
		if g, ok := p.paces.Load(key); ok {
			if !g.(*retransGuard).allow(len(b)) {
				return len(b), nil
			}
		}
		if l, ok := p.sends.Load(key); ok {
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
		key := peerKey(addr)
		if l, ok := p.peers.Load(key); ok {
			l.(*lastHeard).touch()
		}
		if g, ok := p.paces.Load(key); ok {
			g.(*retransGuard).onRecv()
		}
	}
	return n, addr, err
}

// watch starts recording addr. A newer connection from the same address takes
// the record over, and forget then leaves it alone.
func (p *peerActivity) watch(addr net.Addr, suppressAfter time.Duration) (l *lastHeard, forget func()) {
	l = &lastHeard{suppressAfter: suppressAfter}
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

// ConfirmAfter is the silence that a new session waiting for this place has to
// witness: two keepalive intervals and a half, 5 s with the default of 2 s.
func (c *Conn) ConfirmAfter() time.Duration { return c.takeoverAfter / 2 }

// Silence returns for how long nothing has been received from the peer, and
// whether that is long enough to give its place to a new session.
func (c *Conn) Silence() (d time.Duration, replaceable bool) {
	if c.heard == nil {
		return 0, false
	}
	d = c.heard.silence()
	return d, d >= c.takeoverAfter
}
