package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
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
		if old, err := loadProfile(); err == nil && p.Key == "" {
			p.Key = old.Key // GUI never re-sends the stored key
		}
		if err := p.validate(); err != nil {
			errOut(w, 400, err)
			return
		}
		cfgMu.Lock()
		err := writeJSON("profile.json", p)
		cfgMu.Unlock()
		if err != nil {
			errOut(w, 500, err)
			return
		}
		jsonOut(w, 200, map[string]string{"ok": "saved (reconnect to apply)"})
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
		var out json.RawMessage
		if err := postJSON(s.ec, "/v1/exit", in, &out); err != nil {
			errOut(w, 400, err)
			return
		}
		// remember as the default for the next connect
		if p, err := loadProfile(); err == nil {
			p.Exit = in.Tag
			cfgMu.Lock()
			writeJSON("profile.json", p)
			cfgMu.Unlock()
		}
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
		res := []map[string]any{}
		for _, e := range ex.Exits {
			p := probeExit(e.Tag)
			res = append(res, map[string]any{"tag": e.Tag, "expected": e.Country, "ip": p.IP, "country": p.Country, "latency_ms": p.LatencyMs, "error": p.Error,
				"match": e.Country == "" || e.Country == "ANY" || strings.EqualFold(e.Country, p.Country)})
		}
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
		b, _ := os.ReadFile(filepath.Join(logDir, f))
		if len(b) > 64<<10 {
			b = b[len(b)-64<<10:]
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
		p.Key = ""
		m["profile"] = p
		m["has_key"] = true
	} else {
		m["profile"] = nil
		m["has_key"] = false
	}
	m["rules"] = loadRuleManifest()
	if v := otherVPN(); v != "" && s.state == "disconnected" {
		m["other_vpn"] = v
	}
	if s.engine.alive() {
		var raw json.RawMessage
		if getJSON(s.ec, "/v1/status", &raw) == nil {
			m["engine"] = raw
		}
	}
	return m
}

type check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// dnsTXT sends a raw DNS TXT query for Google's resolver-identity name to
// 8.8.8.8:53. With the TUN up this must be hijacked into the tunnelled
// resolver; the answer names the resolver's egress IP, which must equal the
// tunnel exit IP and not the local ISP address.
func dnsResolverIdentity() (string, error) {
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split("o-o.myaddr.l.google.com", ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, 0, 16, 0, 1)
	c, err := net.DialTimeout("udp", "8.8.8.8:53", 3*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	c.Write(q)
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return "", err
	}
	b := buf[:n]
	_ = binary.BigEndian
	// find the TXT rdata: take the last length-prefixed string in the packet
	if n < 20 {
		return "", fmt.Errorf("short reply")
	}
	for i := n - 1; i > 12; i-- {
		l := int(b[i])
		if i+1+l == n && l > 0 && l < 64 {
			return string(b[i+1:]), nil
		}
	}
	return "", fmt.Errorf("no TXT answer")
}

func (s *Supervisor) selftest() map[string]any {
	var cs []check
	add := func(n string, ok bool, d string) { cs = append(cs, check{n, ok, d}) }
	s.mu.Lock()
	connected := s.state == "connected"
	s.mu.Unlock()
	add("connected", connected, s.state)
	if !connected {
		return map[string]any{"checks": cs}
	}
	out, _ := run("/sbin/ifconfig", tunName)
	add("tunnel_interface_up", strings.Contains(out, "UP"), tunName)
	rules, _ := run("/sbin/pfctl", "-a", anchorName, "-sr")
	add("pf_anchor_loaded", strings.Contains(rules, "block drop out"), fmt.Sprintf("%d rules", strings.Count(rules, "\n")))
	pr := probeExit("")
	add("exit_ip_via_engine", pr.IP != "", fmt.Sprintf("%s %s %.0f ms %s", pr.IP, pr.Country, pr.LatencyMs, pr.Error))
	if c, err := net.DialTimeout("tcp6", "[2606:4700:4700::1111]:443", 4*time.Second); err == nil {
		c.Close()
		add("ipv6_blocked", false, "IPv6 connection succeeded: LEAK")
	} else {
		add("ipv6_blocked", true, err.Error())
	}
	if id, err := dnsResolverIdentity(); err != nil {
		add("dns_via_tunnel", false, err.Error())
	} else {
		add("dns_via_tunnel", id == pr.IP, fmt.Sprintf("resolver sees %s, tunnel exit %s", id, pr.IP))
	}
	if c, err := net.DialTimeout("udp", "1.1.1.1:443", 2*time.Second); err == nil {
		c.Write([]byte("x"))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, rerr := c.Read(make([]byte, 16))
		c.Close()
		add("udp_international_blocked", rerr != nil, fmt.Sprintf("no reply expected: %v", rerr))
	}
	return map[string]any{"checks": cs}
}

func serve(sock string, uid int, s *Supervisor) error {
	os.MkdirAll(filepath.Dir(sock), 0o755)
	os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	os.Chmod(sock, 0o600)
	if uid > 0 {
		if err := os.Chown(sock, uid, -1); err != nil {
			return err
		}
	}
	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 5 * time.Second}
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
		fmt.Println(version)
		return
	}
	recoverState()
	s := newSupervisor()
	s.logf("info", "helper %s starting", version)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		s.logf("info", "shutdown signal: clean teardown")
		s.Disconnect()
		os.Remove(sock)
		os.Exit(0)
	}()
	if st := loadSettings(); st.ConnectOnStart {
		if _, err := loadProfile(); err == nil {
			s.Connect()
		}
	}
	if err := serve(sock, uid, s); err != nil {
		s.logf("error", "serve: %v", err)
		os.Exit(1)
	}
	_ = io.EOF
}
