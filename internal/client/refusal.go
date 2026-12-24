package client

import (
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/flog"
	"paqet/internal/metrics"
	"paqet/internal/protocol"
)

// ackQuota is PACK status 8, "quota exceeded" (NODE-API.md section 8).
const ackQuota byte = 8

var (
	refusedMin = 30 * time.Second
	refusedMax = 2 * time.Minute
)

// refusalReasons is the closed label set of the refusal metrics.
var refusalReasons = []string{"unauthorized", "disabled", "expired", "quota"}

// RefusedError reports that the server answered PAUTH with a refusal. The
// account id is kept out of the text: it reaches SOCKS logs for every stream.
type RefusedError struct{ Status byte }

func (e *RefusedError) Error() string {
	return fmt.Sprintf("account authentication refused (status %d: %s)", e.Status, ackText(e.Status))
}

// Reason is the metric label for a terminal refusal, "" for a transient one.
func (e *RefusedError) Reason() string {
	switch e.Status {
	case protocol.AckUnauthorized:
		return "unauthorized"
	case protocol.AckDisabled:
		return "disabled"
	case protocol.AckExpired:
		return "expired"
	case ackQuota:
		return "quota"
	}
	return ""
}

// Terminal reports whether only a change on the server side can lift the
// refusal. Busy is not terminal: the limit may be held by our own previous
// session until the server notices that it is gone.
func (e *RefusedError) Terminal() bool { return e.Reason() != "" }

// refusedBackoff is the slow, bounded, jittered pace used while the server
// refuses the account, so a restored account recovers without a restart.
func refusedBackoff(attempt int) time.Duration {
	d := refusedMin << min(attempt, 8)
	if d > refusedMax || d <= 0 {
		d = refusedMax
	}
	return d/2 + time.Duration(rand.Int63n(int64(d/2)+1))
}

// refusalState is the client-wide view of the account. All sessions share one
// account, so a transition is logged once and not once per session or retry.
type refusalState struct {
	mu     sync.Mutex
	reason string
	counts [4]atomic.Int64
	logf   func(format string, args ...any) // nil = flog.Warnf
}

func (r *refusalState) current() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reason
}

func (r *refusalState) refused(e *RefusedError) {
	reason := e.Reason()
	for i, x := range refusalReasons {
		if x == reason {
			r.counts[i].Add(1)
		}
	}
	r.mu.Lock()
	changed := r.reason != reason
	r.reason = reason
	r.mu.Unlock()
	if changed {
		r.log("server refused the account: %s; retrying every %v or less until it is restored", ackText(e.Status), refusedMax)
	}
}

func (r *refusalState) accepted() {
	r.mu.Lock()
	was := r.reason
	r.reason = ""
	r.mu.Unlock()
	if was != "" {
		r.log("server accepts the account again (was refused: %s)", was)
	}
}

func (r *refusalState) log(format string, args ...any) {
	if r.logf != nil {
		r.logf(format, args...)
		return
	}
	flog.Warnf(format, args...)
}

func (r *refusalState) register() {
	for i, reason := range refusalReasons {
		lb := fmt.Sprintf(`reason=%q`, reason)
		metrics.Register(
			metrics.Gauge{Name: "paqet_client_account_refused", Help: "1 while the server refuses the configured account for this reason", Labels: lb, Value: func() float64 {
				if r.current() == reason {
					return 1
				}
				return 0
			}},
			metrics.Gauge{Name: "paqet_client_account_refusals_total", Help: "authentication attempts refused by the server", Labels: lb, Value: func() float64 { return float64(r.counts[i].Load()) }},
		)
	}
}
