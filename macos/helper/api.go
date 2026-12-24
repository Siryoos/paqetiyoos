package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

func jsonOut(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func errOut(w http.ResponseWriter, code int, err error) {
	jsonOut(w, code, map[string]string{"error": err.Error(), "hint": explain(err.Error())})
}

func (s *Supervisor) handler() http.Handler {
	mux := http.NewServeMux()
	post := func(path string, f func(w http.ResponseWriter, r *http.Request)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				errOut(w, 405, fmt.Errorf("POST only"))
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			f(w, r)
		})
	}
	mux.HandleFunc("/v1/state", func(w http.ResponseWriter, r *http.Request) { jsonOut(w, 200, s.snapshot()) })
	post("/v1/connect", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Connect(); err != nil {
			errOut(w, 500, err)
			return
		}
		jsonOut(w, 200, map[string]string{"ok": "connecting"})
	})
	post("/v1/disconnect", func(w http.ResponseWriter, r *http.Request) {
		s.Disconnect()
		jsonOut(w, 200, map[string]string{"ok": "disconnected"})
	})
	post("/v1/profile", func(w http.ResponseWriter, r *http.Request) {
		var p Profile
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			errOut(w, 400, err)
			return
		}
		cfgMu.Lock()
		defer cfgMu.Unlock()
		if old, err := loadProfile(); err == nil {
			p = mergeProfile(p, old)
		}
		if err := p.validate(); err != nil {
			errOut(w, 400, err)
			return
		}
		err := writeJSON("profile.json", p)
		if err != nil {
			errOut(w, 500, err)
			return
		}
		jsonOut(w, 200, map[string]string{"ok": "saved (reconnect to apply)"})
	})
	// The body is the portable profile document itself. It replaces the stored
	// profile; the reply never repeats a secret.
	post("/v1/import", func(w http.ResponseWriter, r *http.Request) {
		cfgMu.Lock()
		defer cfgMu.Unlock()
		old, _ := loadProfile()
		p, err := importProfile(r.Body, old)
		if err != nil {
			errOut(w, 400, err)
			return
		}
		if err := writeJSON("profile.json", p); err != nil {
			errOut(w, 500, err)
			return
		}
		jsonOut(w, 200, map[string]string{"ok": "imported (reconnect to apply)"})
	})
	post("/v1/settings", func(w http.ResponseWriter, r *http.Request) {
		st := loadSettings()
		if err := json.NewDecoder(r.Body).Decode(&st); err != nil {
			errOut(w, 400, err)
			return
		}
		if err := st.validate(); err != nil {
			errOut(w, 400, err)
			return
		}
		cfgMu.Lock()
		err := writeJSON("settings.json", st)
		cfgMu.Unlock()
		if err != nil {
			errOut(w, 500, err)
			return
		}
		jsonOut(w, 200, map[string]string{"ok": "saved (reconnect to apply)"})
	})
	mux.HandleFunc("/v1/exits", func(w http.ResponseWriter, r *http.Request) {
		var out json.RawMessage
		if err := getJSON(s.ec, "/v1/exits", &out); err != nil {
			errOut(w, 502, err)
			return
		}
		jsonOut(w, 200, out)
	})
	post("/v1/exit", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Tag   string `json:"tag"`
			Reset bool   `json:"reset"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !tagRe.MatchString(in.Tag) {
			errOut(w, 400, fmt.Errorf("bad exit tag"))
			return
		}
		// Strict Privacy resets existing connections on exit change so new
		// connections use the selected network identity. The GUI may still
		// request reset explicitly in any mode.
		if st := loadSettings(); st.Mode == ModeStrict {
			in.Reset = true
		}
		var out json.RawMessage
		if err := postJSON(s.ec, "/v1/exit", in, &out); err != nil {
			errOut(w, 400, err)
			return
		}
		// remember as the default for the next connect
		cfgMu.Lock()
		if p, err := loadProfile(); err == nil {
			p.Exit = in.Tag
			writeJSON("profile.json", p)
		}
		cfgMu.Unlock()
		s.mu.Lock()
		s.probe = Probe{}
		s.mu.Unlock()
		go func() { // refresh observed IP/country for the new exit
			pr := probeExit("")
			s.mu.Lock()
			s.probe = pr
			s.mu.Unlock()
		}()
		jsonOut(w, 200, out)
	})
	post("/v1/reset", func(w http.ResponseWriter, r *http.Request) {
		var out json.RawMessage
		if err := postJSON(s.ec, "/v1/reset", struct{}{}, &out); err != nil {
			errOut(w, 502, err)
			return
		}
		jsonOut(w, 200, out)
	})
	post("/v1/verify", func(w http.ResponseWriter, r *http.Request) {
		var ex struct {
			Exits []struct{ Tag, Country string } `json:"exits"`
		}
		if err := getJSON(s.ec, "/v1/exits", &ex); err != nil {
			errOut(w, 502, err)
			return
		}
		if len(ex.Exits) > 32 {
			ex.Exits = ex.Exits[:32]
		}
		// Each probe is an independent SOCKS5 connection; four at a time keeps
		// the worst case (every exit broken) well inside the HTTP timeout.
		res := make([]map[string]any, len(ex.Exits))
		sem := make(chan struct{}, 4)
		var wg sync.WaitGroup
		for i, e := range ex.Exits {
			wg.Add(1)
			go func(i int, tag, country string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				p := probeExit(tag)
				res[i] = map[string]any{"tag": tag, "expected": country, "ip": p.IP, "country": p.Country, "latency_ms": p.LatencyMs, "error": p.Error,
					"match": country == "" || country == "ANY" || strings.EqualFold(country, p.Country)}
			}(i, e.Tag, e.Country)
		}
		wg.Wait()
		jsonOut(w, 200, map[string]any{"results": res})
	})
	post("/v1/probe", func(w http.ResponseWriter, r *http.Request) {
		p := probeExit("")
		s.mu.Lock()
		s.probe = p
		s.mu.Unlock()
		jsonOut(w, 200, p)
	})
	post("/v1/rules/update", func(w http.ResponseWriter, r *http.Request) {
		infos, err := updateRules()
		if err != nil {
			errOut(w, 502, err)
			return
		}
		jsonOut(w, 200, map[string]any{"rules": infos})
	})
	post("/v1/selftest", func(w http.ResponseWriter, r *http.Request) { jsonOut(w, 200, s.selftest()) })
	mux.HandleFunc("/v1/logs", func(w http.ResponseWriter, r *http.Request) {
		which := r.URL.Query().Get("f")
		files := map[string]string{"helper": "helper.log", "engine": "engine.log", "routing": "sing-box.log"}
		f, ok := files[which]
		if !ok {
			f = "helper.log"
		}
		var b []byte
		if fh, err := os.Open(filepath.Join(logDir, f)); err == nil {
			defer fh.Close()
			if fi, err := fh.Stat(); err == nil {
				if off := fi.Size() - 64<<10; off > 0 {
					fh.Seek(off, io.SeekStart)
				}
				b, _ = io.ReadAll(io.LimitReader(fh, 64<<10))
			}
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write(b)
	})
	return mux
}

func (s *Supervisor) snapshot() map[string]any {
	s.mu.Lock()
	m := map[string]any{
		"state": s.state, "detail": s.detail, "hint": s.hint, "since": s.since.Unix(),
		"net": s.ni, "probe": s.probe, "attempts": s.attempts, "events": s.events,
		"version": version, "want": s.want,
	}
	s.mu.Unlock()
	st := loadSettings()
	if st.DomesticDNS == nil {
		st.DomesticDNS = []string{}
	}
	if st.AlwaysDirect == nil {
		st.AlwaysDirect = []string{}
	}
	m["settings"] = st
	if p, err := loadProfile(); err == nil {
		m["profile"] = p.public()
		m["has_key"] = true
		m["has_account"] = p.AccountID != ""
	} else {
		m["profile"] = nil
		m["has_key"] = false
		m["has_account"] = false
	}
	m["rules"] = loadRuleManifest()
	s.mu.Lock()
	idle, en := s.state == "disconnected", s.engine
	s.mu.Unlock()

	// In Strict Privacy and Lockdown, never expose the real underlying public
	// IP through diagnostics unless a tunnel-protected probe actually
	// observed an exit identity. A stale probe from a previous direct
	// connection would be a leak of the underlying identity.
	if (st.Mode == ModeStrict || st.Mode == ModeLockdown) && s.state != "connected" {
		if pr, ok := m["probe"].(Probe); ok && pr.IP != "" {
			pr.IP = ""
			pr.Country = ""
			pr.Error = "not observed through the tunnel in this mode"
			m["probe"] = pr
		}
	}
	if v := otherVPN(); v != "" && idle {
		m["other_vpn"] = v
	}
	if en.alive() {
		var raw json.RawMessage
		if getJSON(s.ec, "/v1/status", &raw) == nil {
			m["engine"] = raw
		}
	}
	// Verified firewall enforcement: the Protected UI state requires that pf
	// is actually enabled, our anchor is loaded into the kernel, and the main
	// ruleset evaluates the anchor. Configuration alone is not sufficient.
	m["pf_enabled"] = pfIsEnabled()
	m["anchor_loaded"] = anchorIsLoaded()
	m["anchor_wired"] = anchorIsWired()
	return m
}

// pfIsEnabled reports whether pf is currently enabled in the kernel.
func pfIsEnabled() bool {
	out, _ := run("/sbin/pfctl", "-s", "info")
	return strings.Contains(out, "Status: Enabled")
}

// anchorIsLoaded reports whether our pf anchor has rules loaded.
func anchorIsLoaded() bool {
	out, _ := run("/sbin/pfctl", "-a", anchorName, "-sr")
	return strings.TrimSpace(out) != ""
}

// anchorIsWired reports whether the main pf ruleset evaluates our anchor.
func anchorIsWired() bool {
	wired, _, err := anchorWired()
	return err == nil && wired
}

type check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// dnsHijacked sends a DNS query to a resolver address that cannot exist
// (TEST-NET-1). Only the tunnel's DNS hijack can answer it, so any valid reply
// proves that port-53 traffic never leaves the machine toward the real network.
func dnsHijacked() (bool, string) {
	q := []byte{0x51, 0xa7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split("example.com", ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	c, err := net.DialTimeout("udp", "192.0.2.1:53", 3*time.Second)
	if err != nil {
		return false, err.Error()
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	c.Write(q)
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return false, "no answer from the bogus resolver: " + err.Error()
	}
	if n < 12 || buf[0] != 0x51 || buf[1] != 0xa7 || buf[2]&0x80 == 0 {
		return false, "unexpected reply"
	}
	return true, fmt.Sprintf("bogus resolver 192.0.2.1 answered (%d bytes): queries are hijacked", n)
}

// ipv6Blocked tries to move data over IPv6. The TUN stack may complete the TCP
// handshake locally before the reject fires, so only received application
// data counts as a leak.
func ipv6Blocked() (bool, string) {
	c, err := net.DialTimeout("tcp6", "[2606:4700:4700::1111]:80", 4*time.Second)
	if err != nil {
		return true, "connect refused: " + err.Error()
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	c.Write([]byte("GET / HTTP/1.0\r\nHost: 1.1.1.1\r\n\r\n"))
	n, err := c.Read(make([]byte, 64))
	if n > 0 {
		return false, "IPv6 data received: LEAK"
	}
	return true, fmt.Sprintf("no data over IPv6 (%v)", err)
}

func (s *Supervisor) selftest() map[string]any {
	var cs []check
	add := func(n string, ok bool, d string) { cs = append(cs, check{n, ok, d}) }
	s.mu.Lock()
	st := s.state
	s.mu.Unlock()
	add("connected", st == "connected", st)
	if st != "connected" && st != "no-internet" {
		return map[string]any{"checks": cs}
	}
	out, _ := run("/sbin/ifconfig", tunName)
	add("tunnel_interface_up", strings.Contains(out, "UP"), tunName)
	rules, _ := run("/sbin/pfctl", "-a", anchorName, "-sr")
	add("pf_anchor_loaded", strings.Contains(rules, "flags R/R"), fmt.Sprintf("%d rules", strings.Count(rules, "\n")))
	wired, mainRules, _ := anchorWired()
	wd := "main ruleset does NOT evaluate the anchor"
	if wired {
		wd = "main ruleset evaluates the anchor"
	}
	add("pf_anchor_wired", wired, fmt.Sprintf("%s (%d main rules)", wd, strings.Count(mainRules, "\n")))
	info, _ := run("/sbin/pfctl", "-s", "info")
	add("pf_enabled", strings.Contains(info, "Status: Enabled"), "pf must be enabled for any anchor rule to apply")
	if loadSettings().KillSwitch {
		gid := gidFn()
		groupShown := strings.Contains(rules, "group "+egressGroup) || (gid > 0 && strings.Contains(rules, fmt.Sprintf("group %d", gid)))
		add("kill_switch_scoped", groupShown && !strings.Contains(rules, "user 0") && !strings.Contains(rules, "user = 0"),
			fmt.Sprintf("egress pass limited to group %s (gid %d), never user 0", egressGroup, gid))
	}
	pr := probeFn("")
	add("exit_ip_via_engine", pr.IP != "", fmt.Sprintf("%s %s %.0f ms %s", pr.IP, pr.Country, pr.LatencyMs, pr.Error))
	ok, d := ipv6Blocked()
	add("ipv6_blocked", ok, d)
	ok, d = dnsHijacked()
	add("dns_hijacked", ok, d)
	if c, err := net.DialTimeout("udp", "1.1.1.1:443", 2*time.Second); err == nil {
		c.Write([]byte("x"))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, rerr := c.Read(make([]byte, 16))
		c.Close()
		add("udp_international_blocked", rerr != nil, fmt.Sprintf("no reply expected: %v", rerr))
	}
	return map[string]any{"checks": cs}
}

type ctxKey struct{}

// authorize admits only root and the user the helper was installed for. The
// socket is 0600 owned by that user already; the kernel-reported peer uid is a
// second, independent check (defence in depth against a mis-set mode or a
// swapped socket).
func authorize(allowed int, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, _ := r.Context().Value(ctxKey{}).(int)
		if uid != 0 && uid != allowed {
			errOut(w, 403, fmt.Errorf("peer uid %d is not authorised", uid))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func serve(sock string, uid int, s *Supervisor) error {
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		return err
	}
	os.Remove(sock)
	old := syscall.Umask(0o177) // the socket is created 0600 from the start
	ln, err := net.Listen("unix", sock)
	syscall.Umask(old)
	if err != nil {
		return err
	}
	os.Chmod(sock, 0o600)
	if uid > 0 {
		if err := os.Chown(sock, uid, -1); err != nil {
			return err
		}
	}
	srv := &http.Server{
		Handler:           authorize(uid, s.handler()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      180 * time.Second, // /v1/verify probes several exits
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			pu, ok := peerUID(c)
			if !ok {
				pu = -1
			}
			return context.WithValue(ctx, ctxKey{}, pu)
		},
	}
	return srv.Serve(ln)
}

func main() {
	sock, uid := filepath.Join(runDir, "helper.sock"), 0
	for i := 1; i < len(os.Args)-1; i++ {
		switch os.Args[i] {
		case "-sock":
			sock = os.Args[i+1]
		case "-uid":
			fmt.Sscan(os.Args[i+1], &uid)
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "-version" {
		fmt.Println(version, "caps=recover")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "-recover" { // used by the installer: undo anything left behind
		recoverState(false) // installer always clears PF; networking is restored
		return
	}
	if os.Geteuid() != 0 && os.Getenv("PAQETIYOOS_TEST_ROOT") == "" {
		fmt.Fprintln(os.Stderr, "must run as root")
		os.Exit(1)
	}
	if uid <= 0 && os.Getenv("PAQETIYOOS_TEST_ROOT") == "" {
		fmt.Fprintln(os.Stderr, "-uid <installing user> is required")
		os.Exit(1)
	}
	// Load settings before recovering state so a Lockdown helper keeps its
	// kill-switch anchor across a crash instead of briefly opening a leak.
	st := loadSettings()
	recoverState(lockdownIndependent(st.Mode) && loadWant())
	s := newSupervisor()
	s.logf("info", "helper %s starting (mode=%s)", version, st.Mode)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		s.logf("info", "shutdown signal: clean teardown")
		s.shutdown()
		os.Remove(sock)
		os.Exit(0)
	}()
	if st.ConnectOnStart || loadWant() {
		if _, err := loadProfile(); err == nil {
			s.Connect()
		}
	}
	if err := serve(sock, uid, s); err != nil {
		s.logf("error", "serve: %v", err)
		os.Exit(1)
	}
}
