// Package control serves a local-only JSON API over a unix socket (mode 0600,
// optionally chowned to the desktop user) so the macOS app can read status,
// list/select exits and reset streams. It never listens on TCP.
package control

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"time"

	"paqet/internal/client"
	"paqet/internal/conf"
	"paqet/internal/flog"
)

// Start serves the API until ctx is done. stop, which may be nil, ends the
// client: "paqet stop" uses it where a process cannot be sent a signal.
func Start(ctx context.Context, c *client.Client, cfg conf.Control, stop func()) error {
	if conn, err := net.DialTimeout("unix", cfg.Socket, time.Second); err == nil {
		conn.Close()
		return errors.New("another client with this configuration is already running")
	}
	_ = os.Remove(cfg.Socket) // left behind by a crash
	ln, err := net.Listen("unix", cfg.Socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(cfg.Socket, 0o600); err != nil {
		ln.Close()
		return err
	}
	if cfg.UID > 0 {
		gid := cfg.GID
		if gid <= 0 {
			gid = -1
		}
		if err := os.Chown(cfg.Socket, cfg.UID, gid); err != nil {
			ln.Close()
			return err
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) { js(w, 200, c.Status()) })
	mux.HandleFunc("/v1/exits", func(w http.ResponseWriter, r *http.Request) {
		ex, err := c.ListExits(r.Context())
		if err != nil {
			js(w, 502, map[string]string{"error": err.Error()})
			return
		}
		js(w, 200, map[string]any{"selected": c.Exit(), "exits": ex})
	})
	mux.HandleFunc("/v1/exit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			js(w, 405, map[string]string{"error": "POST only"})
			return
		}
		var in struct {
			Tag   string `json:"tag"`
			Reset bool   `json:"reset"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil {
			js(w, 400, map[string]string{"error": err.Error()})
			return
		}
		n, err := c.SetExit(r.Context(), in.Tag, in.Reset)
		if err != nil {
			js(w, 400, map[string]string{"error": err.Error()})
			return
		}
		js(w, 200, map[string]any{"selected": c.Exit(), "streams_closed": n})
	})
	mux.HandleFunc("/v1/reset", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			js(w, 405, map[string]string{"error": "POST only"})
			return
		}
		js(w, 200, map[string]any{"streams_closed": c.ResetStreams()})
	})
	mux.HandleFunc("/v1/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || stop == nil {
			js(w, 405, map[string]string{"error": "POST only"})
			return
		}
		js(w, 200, map[string]string{"ok": "stopping"})
		time.AfterFunc(100*time.Millisecond, stop) // lets the reply out first
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	context.AfterFunc(ctx, func() { srv.Close(); os.Remove(cfg.Socket) })
	flog.Infof("control socket %s", cfg.Socket)
	return nil
}

func js(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
