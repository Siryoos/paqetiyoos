package client

import (
	"context"
	"errors"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"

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
)

func (s State) String() string {
	return [...]string{"healthy", "degraded", "recovering", "failed"}[s]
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
type slot struct {
	id   int
	dial func() (tnet.Conn, error)
	post func(tnet.Conn) // optional: run after a (re)dial, e.g. send TCP flags

	mu   sync.RWMutex
	conn tnet.Conn

	state      atomic.Int32
	active     atomic.Int32
	rttNs      atomic.Int64 // EWMA
	fails      atomic.Int32
	recovering atomic.Bool

	Recoveries    atomic.Int64
	StreamsKilled atomic.Int64 // streams open when a session was replaced
	LastRecovery  atomic.Int64 // ns of most recent recovery duration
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

// fail marks the session failed and starts single-flight recovery.
func (s *slot) fail(ctx context.Context, why error) {
	if s.St() == StateRecovering {
		return
	}
	flog.Infof("session %d failed (%v), recovering", s.id, why)
	s.state.Store(int32(StateFailed))
	go s.recover(ctx)
}

func (s *slot) recover(ctx context.Context) {
	if !s.recovering.CompareAndSwap(false, true) {
		return
	}
	defer s.recovering.Store(false)
	start := time.Now()
	s.state.Store(int32(StateRecovering))

	s.mu.Lock()
	old := s.conn
	s.conn = nil
	s.mu.Unlock()
	if old != nil {
		old.Close()
	}

	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return
		}
		conn, err := s.dial()
		if err == nil && s.post != nil {
			s.post(conn)
		}
		if err == nil {
			s.mu.Lock()
			s.conn = conn
			s.mu.Unlock()
			s.fails.Store(0)
			s.rttNs.Store(0)
			s.state.Store(int32(StateHealthy))
			s.Recoveries.Add(1)
			s.LastRecovery.Store(int64(time.Since(start)))
			flog.Infof("session %d recovered in %v", s.id, time.Since(start).Round(time.Millisecond))
			return
		}
		wait := backoff(attempt)
		flog.Debugf("session %d redial failed (%v), retry in %v", s.id, err, wait)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return
		}
	}
}

// health runs end-to-end ping/pong checks; this is the only place the
// remote peer's liveness is verified.
func (s *slot) health(ctx context.Context) {
	tick := 0
	for {
		iv := healthInterval
		if s.St() != StateHealthy {
			iv = degradedInterval
		}
		select {
		case <-time.After(iv + time.Duration(rand.Int63n(int64(iv/5)))):
		case <-ctx.Done():
			return
		}
		if !s.usable() {
			continue
		}
		c := s.getConn()
		if c == nil {
			continue
		}
		if c.Closed() {
			s.fail(ctx, errors.New("session closed"))
			continue
		}
		t0 := time.Now()
		if err := c.Ping(true); err != nil {
			n := s.fails.Add(1)
			// A ping shares the KCP queue with bulk data, so on a slow link it can
			// time out while the session is still moving data. Only replace a
			// session that is idle (nothing to lose) or has been silent for a long
			// time; smux keepalive and Closed() catch truly dead sessions.
			act := s.active.Load()
			if (n >= failAfter && act == 0) || n >= hardFailAfter {
				s.StreamsKilled.Add(int64(act))
				s.fail(ctx, err)
			} else if n >= failAfter {
				s.state.Store(int32(StateDegraded))
			} else {
				s.state.Store(int32(StateDegraded))
			}
			continue
		}
		s.fails.Store(0)
		s.observeRTT(time.Since(t0))
		s.state.Store(int32(StateHealthy))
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

// open returns a stream on the best session, waiting (with jittered backoff,
// bounded) while all sessions are recovering. No tight retry loops.
func (p *pool) open(ctx context.Context, root context.Context) (tnet.Strm, error) {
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
				s.active.Add(-1)
				s.fail(root, err)
				flog.Debugf("open stream on session %d: %v", s.id, err)
			}
		}
		if time.Now().After(deadline) {
			return nil, ErrNoSession
		}
		w := min(backoff(attempt)/4, time.Until(deadline))
		select {
		case <-time.After(w):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
