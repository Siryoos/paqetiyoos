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

var (
	refusedMin = 30 * time.Second
	refusedMax = 2 * time.Minute
)

// refusalReasons is the closed label set of the refusal metrics.
var refusalReasons = []string{"unauthorized", "disabled", "expired", "quota", "server_key"}

// RefusedError reports that the server answered PAUTH with a refusal or, with
// ServerKey, that this client refused the server: its key is not the pinned one
// and no credential was sent. The account id is kept out of the text: it
// reaches SOCKS logs for every stream.
type RefusedError struct {
	Status    byte
	ServerKey bool
}

func (e *RefusedError) Error() string {
	if e.ServerKey {
		return "the server key does not match the pinned key (wrong server, interception, or a rotated key that needs a new profile)"
	}
	return fmt.Sprintf("account authentication refused (status %d: %s)", e.Status, ackText(e.Status))
}

// Reason is the metric label for a terminal refusal, "" for a transient one.
func (e *RefusedError) Reason() string {
	if e.ServerKey {
		return "server_key"
	}
	switch e.Status {
	case protocol.AckUnauthorized:
		return "unauthorized"
	case protocol.AckDisabled:
		return "disabled"
	case protocol.AckExpired:
		return "expired"
	case protocol.AckQuota:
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

// refusalState deduplicates log lines and counts refusals. All sessions share
// one account, so a transition is logged once and not per session or retry.
// reason is the last one logged; network failures in between do not clear it.
// The current state is Client.accountRefused.
type refusalState struct {
	mu     sync.Mutex
	reason string
	counts [5]atomic.Int64
	logf   func(format string, args ...any) // nil = flog.Warnf
}

// accountRefused is the reason while every session is refused, else "".
func (c *Client) accountRefused() string {
	if re, ok := c.pool.refused().(*RefusedError); ok {
		return re.Reason()
	}
	return ""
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
		r.log("%v; retrying every %v or less until this is resolved", e, refusedMax)
	}
}

func (r *refusalState) accepted() {
	r.mu.Lock()
	was := r.reason
	r.reason = ""
	r.mu.Unlock()
	if was != "" {
		r.log("connection accepted again (was refused: %s)", was)
	}
}

func (r *refusalState) log(format string, args ...any) {
	if r.logf != nil {
		r.logf(format, args...)
		return
	}
	flog.Warnf(format, args...)
}

func (c *Client) registerRefusalMetrics() {
	for i, reason := range refusalReasons {
		lb := fmt.Sprintf(`reason=%q`, reason)
		metrics.Register(
			metrics.Gauge{Name: "paqet_client_account_refused", Help: "1 while connecting is refused for this reason (server_key: refused by this client)", Labels: lb, Value: func() float64 {
				if c.accountRefused() == reason {
					return 1
				}
				return 0
			}},
			metrics.Gauge{Name: "paqet_client_account_refusals_total", Help: "connection attempts refused", Labels: lb, Value: func() float64 { return float64(c.account.counts[i].Load()) }},
		)
	}
}
