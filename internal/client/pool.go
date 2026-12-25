package client

import (
	"context"
	"errors"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"

	"paqet/internal/flog"
	"paqet/internal/tnet"
)

// State is the health state of one transport session.
type State int32

const (
	StateHealthy State = iota
	StateDegraded
	StateRecovering
	StateFailed
	// StateRefused: the server answers but refuses the account (unauthorized,
	// disabled, expired, quota). Retried slowly until the account is restored.
	StateRefused
)

func (s State) String() string {
	return [...]string{"healthy", "degraded", "recovering", "failed", "refused"}[s]
}

var (
	healthInterval   = 5 * time.Second
	degradedInterval = 2 * time.Second
	pingTimeout      = 4 * time.Second
	backoffMin       = 500 * time.Millisecond
	backoffMax       = 30 * time.Second
	openWaitMax      = 15 * time.Second
)

const (
	failAfter     = 3             // consecutive failed pings before session is replaced
	hardFailAfter = 4 * failAfter // replace even a busy session after this many misses
	tcpfEvery     = 6             // refresh TCP flags on the server every N health ticks
)

var ErrNoSession = errors.New("no healthy transport session available")

// backoff returns an exponentially growing delay with full jitter in [d/2, d].
func backoff(attempt int) time.Duration {
	d := backoffMin << min(attempt, 8)
	if d > backoffMax || d <= 0 {
		d = backoffMax
	}
	return d/2 + time.Duration(rand.Int63n(int64(d/2)+1))
}

// slot is one transport session plus its health bookkeeping.
//
// mu guards conn, closed and every state transition. A result that belongs to
// one connection (a ping, a failed open) is only applied while that connection
// is still installed, so a late failure of a replaced session can neither tear
// down its successor nor strand the slot in a non-recovering state.
type slot struct {
	id      int
	ctx     context.Context // client lifetime; nil = background (tests)
	dial    func(context.Context) (tnet.Conn, error)
	bye     func(tnet.Conn) // optional: tells the server that a live session ends
	post    func(tnet.Conn) // optional: refresh after N health ticks, e.g. TCP flags
	account *refusalState   // optional: shared by all slots of a client
	wake    chan struct{}   // optional: ends the wait before the next dial
	network func() uint64   // optional: the generation of the current network

	mu     sync.RWMutex
	conn   tnet.Conn
	closed bool
	wg     sync.WaitGroup // health and recovery goroutines

	state   atomic.Int32
	active  atomic.Int32
	rttNs   atomic.Int64 // EWMA
	fails   atomic.Int32
	netGen  atomic.Uint64                // network generation of conn
	refusal atomic.Pointer[RefusedError] // set while state is StateRefused

	Recoveries    atomic.Int64
	StreamsKilled atomic.Int64 // streams open when a session was replaced
	LastRecovery  atomic.Int64 // ns of most recent recovery duration
}

func (s *slot) context() context.Context {
	if s.ctx == nil {
		return context.Background()
	}
	return s.ctx
}

func (s *slot) St() State { return State(s.state.Load()) }

func (s *slot) usable() bool {
	st := s.St()
	return st == StateHealthy || st == StateDegraded
}

// score: lower is better. Combines load and smoothed RTT; degraded sessions
// are penalised so they are only used when the healthy ones are far busier.
func (s *slot) score() float64 {
	rtt := float64(s.rttNs.Load())/1e6 + 10
	sc := float64(s.active.Load()+1) * rtt
	if s.St() == StateDegraded {
		sc *= 4
	}
	return sc
}

func (s *slot) getConn() tnet.Conn {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.conn
}

func (s *slot) observeRTT(d time.Duration) {
	old := s.rttNs.Load()
	if old == 0 {
		s.rttNs.Store(int64(d))
		return
	}
	s.rttNs.Store(old + (int64(d)-old)/8)
}

// start runs f on a goroutine that close waits for. It reports false, without
// running f, once the slot is closed.
func (s *slot) start(f func()) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.startLocked(f)
}

func (s *slot) startLocked(f func()) bool {
	if s.closed {
		return false
	}
	s.wg.Add(1)
	go func() { defer s.wg.Done(); f() }()
	return true
}

// install makes conn the live session. A connection that arrives after the
// slot was closed or its context cancelled is closed here, not leaked.
func (s *slot) install(conn tnet.Conn) bool {
	s.mu.Lock()
	if s.closed || s.context().Err() != nil {
		s.mu.Unlock()
		s.end(conn)
		return false
	}
	s.conn = conn
	if s.network != nil {
		s.netGen.Store(s.network())
	}
	s.fails.Store(0)
	s.rttNs.Store(0)
	s.refusal.Store(nil)
	s.state.Store(int32(StateHealthy))
	s.mu.Unlock()
	if s.account != nil {
		s.account.accepted()
	}
	return true
}

// fail replaces conn if it is still the live session; otherwise somebody else
// already did and there is nothing to do.
func (s *slot) fail(conn tnet.Conn, why error) {
	s.mu.Lock()
	if s.closed || conn == nil || s.conn != conn {
		s.mu.Unlock()
		return
	}
	s.conn = nil
	s.state.Store(int32(StateRecovering))
	s.StreamsKilled.Add(int64(s.active.Load()))
	s.startLocked(func() {
		conn.Close()
		s.redial()
	})
	s.mu.Unlock()
	flog.Infof("session %d failed (%v), recovering", s.id, why)
}

// healthy applies a successful ping of conn if it is still the live session.
func (s *slot) healthy(conn tnet.Conn, rtt time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.conn != conn {
		return false
	}
	s.fails.Store(0)
	s.observeRTT(rtt)
	s.state.Store(int32(StateHealthy))
	return true
}

// missed counts a failed ping of conn, 0 if conn is no longer the live session.
func (s *slot) missed(conn tnet.Conn) int32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.conn != conn {
		return 0
	}
	s.state.Store(int32(StateDegraded))
	return s.fails.Add(1)
}

// note records a failed dial and returns how long to wait before the next one.
// refusals counts consecutive terminal refusals.
func (s *slot) note(err error, attempt, refusals int) (time.Duration, bool) {
	var re *RefusedError
	if errors.As(err, &re) && re.Terminal() {
		s.refusal.Store(re)
		s.setUnlessClosed(StateRefused)
		if s.account != nil {
			s.account.refused(re)
		}
		return refusedBackoff(refusals), true
	}
	s.setUnlessClosed(StateRecovering)
	s.refusal.Store(nil)
	return backoff(attempt), false
}

func (s *slot) setUnlessClosed(st State) {
	s.mu.Lock()
	if !s.closed {
		s.state.Store(int32(st))
	}
	s.mu.Unlock()
}

// redial dials until a session is installed or the slot is closed. Exactly one
// redial runs per slot: it is started only by the caller that took conn out.
func (s *slot) redial() {
	ctx, start := s.context(), time.Now()
	for attempt, refusals := 0, 0; ctx.Err() == nil; {
		conn, err := s.dial(ctx)
		if err == nil {
			if !s.install(conn) {
				return
			}
			s.Recoveries.Add(1)
			s.LastRecovery.Store(int64(time.Since(start)))
			flog.Infof("session %d recovered in %v", s.id, time.Since(start).Round(time.Millisecond))
			return
		}
		if ctx.Err() != nil {
			return
		}
		wait, refused := s.note(err, attempt, refusals)
		if !refused && attempt == 0 { // once per outage; the retries are debug output
			flog.Warnf("session %d cannot reconnect yet: %v", s.id, err)
		}
		if refused {
			attempt, refusals = 0, refusals+1
		} else {
			attempt, refusals = attempt+1, 0
		}
		flog.Debugf("session %d redial failed (%v), retry in %v", s.id, err, wait)
		if !s.pause(wait) {
			return
		}
	}
}

// pause is sleep, cut short by retryNow.
func (s *slot) pause(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-s.wake:
	case <-s.context().Done():
		return false
	}
	return true
}

// retryNow makes a slot that is waiting to dial again do so at once.
func (s *slot) retryNow() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// close stops recovery, closes the live session and waits for the goroutines.
// The slot's context must have been cancelled.
func (s *slot) close() {
	s.mu.Lock()
	s.closed = true
	conn := s.conn
	s.conn = nil
	s.state.Store(int32(StateFailed))
	s.mu.Unlock()
	if conn != nil {
		s.end(conn)
	}
	s.wg.Wait()
}

// end closes a working connection on purpose, after saying goodbye.
func (s *slot) end(conn tnet.Conn) {
	if s.bye != nil {
		s.bye(conn)
	}
	conn.Close()
}

// health runs end-to-end ping/pong checks; this is the only place the
// remote peer's liveness is verified.
func (s *slot) health() {
	ctx, tick := s.context(), 0
	for {
		iv := healthInterval
		if s.St() != StateHealthy {
			iv = degradedInterval
		}
		if !sleep(ctx, iv+time.Duration(rand.Int63n(int64(iv/5)))) {
			return
		}
		c := s.getConn()
		if c == nil {
			continue // recovering or refused: redial owns the slot
		}
		if c.Closed() {
			s.fail(c, errors.New("session closed"))
			continue
		}
		t0 := time.Now()
		if err := c.Ping(true); err != nil {
			// A ping shares the KCP queue with bulk data, so on a slow link it can
			// time out while the session is still moving data. Only replace a
			// session that is idle (nothing to lose) or has been silent for a long
			// time; smux keepalive and Closed() catch truly dead sessions.
			n := s.missed(c)
			if (n >= failAfter && s.active.Load() == 0) || n >= hardFailAfter {
				s.fail(c, err)
			}
			continue
		}
		if !s.healthy(c, time.Since(t0)) {
			continue
		}
		tick++
		if s.post != nil && tick%tcpfEvery == 0 {
			s.post(c)
		}
	}
}

// pool selects among slots by health and load.
type pool struct {
	slots []*slot
}

func (p *pool) pick() *slot {
	var best *slot
	var bs float64
	for _, s := range p.slots {
		if !s.usable() {
			continue
		}
		if sc := s.score(); best == nil || sc < bs {
			best, bs = s, sc
		}
	}
	return best
}

type trackedStrm struct {
	tnet.Strm
	s    *slot
	once sync.Once
}

func (t *trackedStrm) Close() error {
	t.once.Do(func() { t.s.active.Add(-1) })
	return t.Strm.Close()
}

// refused returns the refusal when every session is refused by the server, so
// callers fail at once with the reason instead of waiting for a session.
func (p *pool) refused() error {
	var last *RefusedError
	for _, s := range p.slots {
		r := s.refusal.Load()
		if r == nil {
			return nil
		}
		last = r
	}
	if last == nil {
		return nil
	}
	return last
}

// open returns a stream on the best session, waiting (with jittered backoff,
// bounded) while all sessions are recovering. No tight retry loops. Only the
// opening of an empty stream is retried; application bytes never are.
func (p *pool) open(ctx context.Context) (tnet.Strm, error) {
	deadline := time.Now().Add(openWaitMax)
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if s := p.pick(); s != nil {
			if c := s.getConn(); c != nil {
				s.active.Add(1)
				st, err := c.OpenStrm()
				if err == nil {
					return &trackedStrm{Strm: st, s: s}, nil
				}
				// A saturated uplink can delay the SYN of a new stream; that must not
				// cost the streams that are already moving data.
				if n := s.active.Add(-1); n <= 0 || !errors.Is(err, smux.ErrTimeout) {
					s.fail(c, err)
				}
				flog.Debugf("open stream on session %d: %v", s.id, err)
			}
		} else if err := p.refused(); err != nil {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, ErrNoSession
		}
		if !sleep(ctx, min(backoff(attempt)/4, time.Until(deadline))) {
			return nil, ctx.Err()
		}
	}
}
