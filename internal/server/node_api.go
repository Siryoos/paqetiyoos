package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"paqet/internal/accounts"
	"paqet/internal/flog"
	"paqet/internal/metrics"
)

const maxAPIBody = 64 << 10

// Node API requests by outcome.
var statAPI struct{ ok, clientError, unauthorized, serverError atomic.Int64 }

// startNodeAPI serves the control API of docs/production/NODE-API.md if it is
// configured. Configuration validation guarantees a token on TCP and TLS on
// non-loopback addresses.
func (s *Server) startNodeAPI() error {
	cfg := s.cfg.NodeAPI
	if cfg.Listen == "" {
		return nil
	}
	var tlsCfg *tls.Config
	if cfg.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return err
		}
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	}

	var ln net.Listener
	var err error
	if path := cfg.UnixPath(); path != "" {
		ln, err = listenUnix(path)
	} else {
		ln, err = net.Listen("tcp", cfg.Listen)
	}
	if err != nil {
		return err
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	registerAPIMetrics()
	s.nodeAPI = &http.Server{
		Handler:           s.nodeAPIHandler(cfg.Token),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	go s.nodeAPI.Serve(ln)
	flog.Infof("node API listening on %s", cfg.Listen)
	return nil
}

// listenUnix opens a socket only this user can connect to. A leftover socket is
// replaced; the lock on accounts.state_dir rules out a second live server.
func listenUnix(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode().Type() != fs.ModeSocket {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func (s *Server) stopNodeAPI() {
	if s.nodeAPI == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if s.nodeAPI.Shutdown(ctx) != nil {
		s.nodeAPI.Close()
	}
}

func registerAPIMetrics() {
	const name, help = "paqet_node_api_requests_total", "node API requests by outcome"
	g := func(outcome string, a *atomic.Int64) metrics.Gauge {
		return metrics.Gauge{Name: name, Help: help, Labels: `outcome="` + outcome + `"`, Value: func() float64 { return float64(a.Load()) }}
	}
	metrics.Register(
		g("ok", &statAPI.ok), g("client_error", &statAPI.clientError),
		g("unauthorized", &statAPI.unauthorized), g("server_error", &statAPI.serverError),
	)
}

// nodeAPIHandler returns the API behind the bearer token. An empty token
// disables the check; that is only possible on a unix socket.
func (s *Server) nodeAPIHandler(token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/info", s.apiInfo)
	mux.HandleFunc("GET /v1/usage", s.apiUsage)
	mux.HandleFunc("GET /v1/accounts", s.apiListAccounts)
	mux.HandleFunc("GET /v1/accounts/{id}", s.apiGetAccount)
	mux.HandleFunc("PUT /v1/accounts/{id}", s.apiPutAccount)
	mux.HandleFunc("DELETE /v1/accounts/{id}", s.apiDeleteAccount)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, apiError{Code: "not_found", Message: "no such resource"})
	})

	want := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token != "" {
			bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			got := sha256.Sum256([]byte(bearer))
			if subtle.ConstantTimeCompare(got[:], want[:]) != 1 || !ok {
				statAPI.unauthorized.Add(1)
				writeError(w, http.StatusUnauthorized, apiError{Code: "unauthorized", Message: "unauthorized"})
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxAPIBody)
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		mux.ServeHTTP(rec, r)
		switch {
		case rec.status >= 500:
			statAPI.serverError.Add(1)
		case rec.status >= 400:
			statAPI.clientError.Add(1)
		default:
			statAPI.ok.Add(1)
		}
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	// Generation is the stored generation on a 409.
	Generation int64 `json:"generation,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, e apiError) {
	writeJSON(w, status, map[string]apiError{"error": e})
}

// fail maps an error of the accounts package to a response.
func fail(w http.ResponseWriter, err error) {
	var gen *accounts.GenerationError
	switch {
	case errors.As(err, &gen):
		code := "generation_conflict"
		if errors.Is(err, accounts.ErrStale) {
			code = "stale_generation"
		}
		writeError(w, http.StatusConflict, apiError{Code: code, Message: err.Error(), Generation: gen.Stored})
	case errors.Is(err, accounts.ErrInvalid):
		writeError(w, http.StatusBadRequest, apiError{Code: "invalid_request", Message: err.Error()})
	case errors.Is(err, accounts.ErrNotFound):
		writeError(w, http.StatusNotFound, apiError{Code: "not_found", Message: err.Error()})
	default:
		flog.Errorf("node API: %v", err)
		writeError(w, http.StatusInternalServerError, apiError{Code: "state_unavailable", Message: accounts.ErrState.Error()})
	}
}

// nodeFeatures names behaviour of API version 1 that a controller may rely on.
// A node that does not list a name may lack the behaviour (NODE-API section 4).
var nodeFeatures = []string{
	"session_takeover", // at max_sessions a silent session is replaced (section 10)
	"session_trim",     // lowering max_sessions closes the sessions above it
	"lease",            // lease_until ends service without changing expires_at
}

func (s *Server) apiInfo(w http.ResponseWriter, _ *http.Request) {
	type capacity struct {
		MaxAccounts int `json:"max_accounts"` // 0 = no fixed limit
		MaxStreams  int `json:"max_streams"`
	}
	type load struct {
		Accounts       int   `json:"accounts"`
		ActiveSessions int64 `json:"active_sessions"`
		OpenStreams    int64 `json:"open_streams"`
	}
	mgr := s.accountsMgr()
	instance, epoch := mgr.Identity()
	writeJSON(w, http.StatusOK, struct {
		APIVersion int        `json:"api_version"`
		InstanceID string     `json:"instance_id"`
		Epoch      string     `json:"epoch"`
		Version    string     `json:"version"`
		StartedAt  time.Time  `json:"started_at"`
		Ready      bool       `json:"ready"`
		Exits      []exitInfo `json:"exits"`
		Capacity   capacity   `json:"capacity"`
		Features   []string   `json:"features"`
		Load       load       `json:"load"`
	}{
		1, instance, epoch, s.Version, s.startedAt.UTC().Truncate(time.Second), s.Ready(), s.exitList(nil),
		capacity{MaxStreams: s.cfg.Egress.MaxStreams},
		nodeFeatures,
		load{mgr.Configured(), mgr.ActiveSessions(), s.streamsOpen.Load()},
	})
}

func (s *Server) apiUsage(w http.ResponseWriter, _ *http.Request) {
	u, err := s.accountsMgr().Usage()
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) apiListAccounts(w http.ResponseWriter, _ *http.Request) {
	list, err := s.accountsMgr().List()
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accounts": list})
}

func (s *Server) apiGetAccount(w http.ResponseWriter, r *http.Request) {
	d, err := s.accountsMgr().Get(r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) apiPutAccount(w http.ResponseWriter, r *http.Request) {
	var spec accounts.Spec
	if err := decodeBody(r.Body, &spec); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, apiError{Code: "body_too_large", Message: "body exceeds 64 KiB"})
			return
		}
		writeError(w, http.StatusBadRequest, apiError{Code: "invalid_request", Message: "body is not a valid account: " + err.Error()})
		return
	}
	d, created, err := s.accountsMgr().Put(r.PathValue("id"), spec)
	if err != nil {
		fail(w, err)
		return
	}
	flog.Infof("node API: account=%s generation=%d status=%s", d.ID, d.Generation, d.Status)
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, d)
}

func (s *Server) apiDeleteAccount(w http.ResponseWriter, r *http.Request) {
	generation, err := strconv.ParseInt(r.URL.Query().Get("generation"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, apiError{Code: "invalid_request", Message: "generation query parameter is required"})
		return
	}
	d, err := s.accountsMgr().Delete(r.PathValue("id"), generation)
	if err != nil {
		fail(w, err)
		return
	}
	flog.Infof("node API: account=%s generation=%d deleted", d.ID, d.Generation)
	writeJSON(w, http.StatusOK, d)
}

// decodeBody reads exactly one JSON value without unknown fields.
func decodeBody(r io.Reader, v any) error {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}
