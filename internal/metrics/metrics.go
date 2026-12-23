// Package metrics exposes a minimal Prometheus text endpoint. It is off by
// default and refuses non-loopback listen addresses (scrape via a local agent
// or SSH tunnel). Labels are limited to a small fixed set (no per-stream or
// per-destination labels), so cardinality is bounded.
package metrics

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/pprof"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

type Gauge struct {
	Name, Help string
	Labels     string // pre-rendered, e.g. `session="1"`; bounded by conn count (<=256)
	Value      func() float64
}

var (
	mu     sync.Mutex
	gauges []Gauge
)

func Register(g ...Gauge) { mu.Lock(); gauges = append(gauges, g...); mu.Unlock() }

func snake(s string) string {
	rs := []rune(s)
	var b strings.Builder
	for i, r := range rs {
		if r >= 'A' && r <= 'Z' {
			// boundary: lower->Upper, or end of an acronym run (UPPER followed by Upper+lower)
			if i > 0 && (rs[i-1] >= 'a' && rs[i-1] <= 'z' || (rs[i-1] >= 'A' && rs[i-1] <= 'Z' && i+1 < len(rs) && rs[i+1] >= 'a' && rs[i+1] <= 'z')) {
				b.WriteByte('_')
			}
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Render writes all metrics in Prometheus text exposition format.
func Render(w *strings.Builder) {
	s := kcp.DefaultSnmp.Copy()
	h, v := s.Header(), s.ToSlice()
	for i := range h {
		n := "paqet_kcp_" + snake(h[i])
		f, _ := strconv.ParseFloat(v[i], 64)
		typ := "counter"
		if strings.HasPrefix(h[i], "Curr") {
			typ = "gauge"
		}
		fmt.Fprintf(w, "# TYPE %s %s\n%s %g\n", n, typ, n, f)
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Fprintf(w, "# TYPE paqet_goroutines gauge\npaqet_goroutines %d\n", runtime.NumGoroutine())
	fmt.Fprintf(w, "# TYPE paqet_heap_alloc_bytes gauge\npaqet_heap_alloc_bytes %d\n", ms.HeapAlloc)
	fmt.Fprintf(w, "# TYPE paqet_sys_bytes gauge\npaqet_sys_bytes %d\n", ms.Sys)
	fmt.Fprintf(w, "# TYPE paqet_gc_pause_total_seconds counter\npaqet_gc_pause_total_seconds %g\n", float64(ms.PauseTotalNs)/1e9)
	fmt.Fprintf(w, "# TYPE paqet_gc_cycles_total counter\npaqet_gc_cycles_total %d\n", ms.NumGC)
	fmt.Fprintf(w, "# TYPE paqet_heap_mallocs_total counter\npaqet_heap_mallocs_total %d\n", ms.Mallocs)
	fmt.Fprintf(w, "# TYPE paqet_heap_alloc_bytes_total counter\npaqet_heap_alloc_bytes_total %d\n", ms.TotalAlloc)
	renderProcess(w)

	mu.Lock()
	gs := append([]Gauge(nil), gauges...)
	mu.Unlock()
	sort.SliceStable(gs, func(i, j int) bool { return gs[i].Name < gs[j].Name })
	last := ""
	for _, g := range gs {
		if g.Name != last {
			typ := "gauge"
			if strings.HasSuffix(g.Name, "_total") {
				typ = "counter"
			}
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", g.Name, g.Help, g.Name, typ)
			last = g.Name
		}
		if g.Labels != "" {
			fmt.Fprintf(w, "%s{%s} %g\n", g.Name, g.Labels, g.Value())
		} else {
			fmt.Fprintf(w, "%s %g\n", g.Name, g.Value())
		}
	}
}

// CheckListen rejects anything but a loopback address.
func CheckListen(addr string) error { return CheckListenAllow(addr, false) }

// CheckListenAllow validates a listen address; non-loopback is only accepted
// when allowRemote is explicitly true.
func CheckListenAllow(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if host == "" {
		if allowRemote {
			return nil
		}
		return fmt.Errorf("metrics listen %q must be a loopback address", addr)
	}
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) && !allowRemote {
		return fmt.Errorf("metrics listen %q must be a loopback address", addr)
	}
	return nil
}

func Serve(ctx context.Context, addr string, withPprof bool) error {
	return ServeWithOptions(ctx, addr, withPprof, false)
}

// ServeWithOptions starts the Prometheus endpoint. allowRemote must be set
// explicitly by configuration to bind outside loopback.
func ServeWithOptions(ctx context.Context, addr string, withPprof, allowRemote bool) error {
	if err := CheckListenAllow(addr, allowRemote); err != nil {
		return err
	}
	if withPprof && allowRemote {
		return fmt.Errorf("pprof requires a loopback metrics listener")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(rw http.ResponseWriter, _ *http.Request) {
		var b strings.Builder
		Render(&b)
		rw.Header().Set("Content-Type", "text/plain; version=0.0.4")
		rw.Write([]byte(b.String()))
	})
	if withPprof {
		// contention/blocking profiles are only sampled while pprof is enabled (diagnostics only)
		runtime.SetMutexProfileFraction(10)
		runtime.SetBlockProfileRate(1_000_000)
		mux.HandleFunc("/debug/pprof/", pprof.Index)
		mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
		mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	go func() { <-ctx.Done(); srv.Close() }()
	return nil
}

// ServeHealth starts a minimal HTTP probe listener exposing only /livez and
// /readyz. It carries no metrics, pprof or diagnostic data. ready may be nil
// (treated as not ready). The listener is closed when ctx is cancelled.
func ServeHealth(ctx context.Context, addr string, ready func() bool) error {
	if addr == "" {
		return nil
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("health listen %q: %w", addr, err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/livez", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if ready != nil && ready() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ready\n"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	go func() { <-ctx.Done(); srv.Close() }()
	return nil
}
