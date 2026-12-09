package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	version    = "dev"
	binDir     = "/Library/PrivilegedHelperTools/Paqetiyoos"
	engineSock = filepath.Join(runDir, "engine.sock")
)

type Event struct {
	T   int64  `json:"t"`
	Lvl string `json:"lvl"`
	Msg string `json:"msg"`
}

type Supervisor struct {
	mu       sync.Mutex
	state    string // disconnected connecting connected reconnecting waiting disconnecting
	detail   string
	hint     string
	since    time.Time
	want     bool
	ni       NetInfo
	pf       pfState
	engine   *proc
	sb       *proc
	ec       *http.Client
	probe    Probe
	events   []Event
	attempts int
	lastOK   time.Time
	cancel   chan struct{}
}

func newSupervisor() *Supervisor {
	return &Supervisor{state: "disconnected", since: time.Now(), ec: unixClient(engineSock)}
}

func (s *Supervisor) logf(lvl, f string, a ...any) {
	m := fmt.Sprintf(f, a...)
	s.mu.Lock()
	s.events = append(s.events, Event{time.Now().Unix(), lvl, m})
	if len(s.events) > 300 {
		s.events = s.events[len(s.events)-300:]
	}
	s.mu.Unlock()
	os.MkdirAll(logDir, 0o755)
	if f, err := os.OpenFile(filepath.Join(logDir, "helper.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640); err == nil {
		fmt.Fprintf(f, "%s [%s] %s\n", time.Now().Format(time.RFC3339), lvl, m)
		f.Close()
	}
}

func (s *Supervisor) set(state, detail string) {
	s.mu.Lock()
	if s.state != state {
		s.since = time.Now()
	}
	s.state, s.detail = state, detail
	if state == "connected" {
		s.hint = ""
	}
	s.mu.Unlock()
	s.logf("info", "state=%s %s", state, detail)
}

func (s *Supervisor) failHint(err error) {
	s.mu.Lock()
	s.hint = explain(err.Error())
	s.mu.Unlock()
}

// Connect starts (or restarts) the supervised connection; it returns at once.
func (s *Supervisor) Connect() error {
	s.mu.Lock()
	if s.want {
		s.mu.Unlock()
		return nil
	}
	s.want = true
	s.cancel = make(chan struct{})
	c := s.cancel
	s.mu.Unlock()
	go s.loop(c)
	return nil
}

func (s *Supervisor) Disconnect() {
	s.mu.Lock()
	if !s.want && s.state == "disconnected" {
		s.mu.Unlock()
		return
	}
	s.want = false
	c := s.cancel
	s.mu.Unlock()
	if c != nil {
		close(c)
	}
	s.set("disconnecting", "")
	s.teardown(true)
	s.set("disconnected", "")
}

func (s *Supervisor) teardown(clearPF bool) {
	s.mu.Lock()
	sb, en := s.sb, s.engine
	s.sb, s.engine = nil, nil
	s.mu.Unlock()
	if sb != nil {
		sb.stop(5 * time.Second)
	}
	if en != nil {
		en.stop(3 * time.Second)
	}
	if clearPF {
		pfClear(&s.pf)
		saveState(&s.pf)
	}
}

func (s *Supervisor) sleepOrCancel(c chan struct{}, d time.Duration) bool {
	select {
	case <-c:
		return false
	case <-time.After(d):
		return true
	}
}

// loop connects, then watches health, network changes and process liveness.
// While reconnecting the pf kill switch stays in place: a failing tunnel never
// opens a leak.
func (s *Supervisor) loop(c chan struct{}) {
	for {
		st := loadSettings()
		err := s.connectOnce(st)
		if err == nil {
			s.attempts = 0
			if !s.watch(c, st) {
				return
			}
		} else {
			s.logf("error", "connect failed: %v", err)
			s.failHint(err)
			s.teardown(false)
			if !st.AutoReconnect || strings.Contains(err.Error(), "other VPN active") || strings.Contains(err.Error(), "no profile") {
				// not transient: do not retry in a loop
				s.mu.Lock()
				s.want = false
				s.mu.Unlock()
				s.teardown(true)
				s.set("disconnected", "connect failed: "+err.Error())
				return
			}
		}
		s.attempts++
		d := time.Duration(1<<min(s.attempts, 5)) * time.Second
		s.set("reconnecting", fmt.Sprintf("retry in %s (attempt %d)", d, s.attempts))
		if !s.sleepOrCancel(c, d) {
			return
		}
	}
}

func (s *Supervisor) connectOnce(st Settings) error {
	p, err := loadProfile()
	if err != nil {
		return fmt.Errorf("no profile configured: %v", err)
	}
	if err := p.validate(); err != nil {
		return err
	}
	srv, sport, _ := splitHostPortIP(p.Server)
	s.set("connecting", "detecting network")
	if v := otherVPN(); v != "" {
		return fmt.Errorf("other VPN active on %s: disconnect it first", v)
	}
	ni, err := detectNet()
	if err != nil {
		s.set("waiting", err.Error())
		return err
	}
	s.mu.Lock()
	s.ni = ni
	s.mu.Unlock()

	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return err
	}
	// Kill-switch/RST rules first, so nothing leaks while the tunnel is built.
	if err := pfLoad(pfRules(srv, sport, p.LocalPort, st.KillSwitch, ni.Physical), &s.pf); err != nil {
		return err
	}
	saveState(&s.pf)

	s.set("connecting", "starting Paqetiyoos engine")
	cfgPath := filepath.Join(runDir, "engine.yaml")
	if err := os.WriteFile(cfgPath, []byte(engineYAML(p, ni, engineSock)), 0o600); err != nil {
		return err
	}
	os.Remove(engineSock)
	en, err := startProc("engine", filepath.Join(binDir, "paqetiyoos"), []string{"run", "-c", cfgPath}, "engine.log")
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.engine = en
	s.mu.Unlock()
	var stat struct {
		Sessions []struct {
			State string  `json:"state"`
			RTT   float64 `json:"rtt_ms"`
		} `json:"sessions"`
	}
	deadline := time.Now().Add(40 * time.Second)
	for ok := false; !ok; {
		if !en.alive() {
			return fmt.Errorf("engine exited: see engine.log")
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("session timeout: server did not answer")
		}
		if getJSON(s.ec, "/v1/status", &stat) == nil && len(stat.Sessions) > 0 && stat.Sessions[0].State == "healthy" && stat.Sessions[0].RTT > 0 {
			ok = true
		} else {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if err := getJSON(s.ec, "/v1/exits", nil); err != nil {
		return fmt.Errorf("session up but exit list failed (server too old or key mismatch?): %v", err)
	}

	s.set("connecting", "starting routing engine")
	dom := st.DomesticDNS
	if len(dom) == 0 {
		dom = systemDNS(ni)
	}
	sbPath := filepath.Join(runDir, "sing-box.json")
	if err := os.WriteFile(sbPath, renderSingbox(st, dom, srv, filepath.Join(supportDir, "rules")), 0o600); err != nil {
		return err
	}
	if out, err := run(filepath.Join(binDir, "sing-box"), "check", "-c", sbPath); err != nil {
		return fmt.Errorf("routing config invalid: %s", strings.TrimSpace(out))
	}
	sb, err := startProc("sing-box", filepath.Join(binDir, "sing-box"), []string{"run", "-c", sbPath, "-D", runDir}, "sing-box.log")
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.sb = sb
	s.mu.Unlock()
	deadline = time.Now().Add(20 * time.Second)
	for {
		if !sb.alive() {
			return fmt.Errorf("routing engine exited: see sing-box.log")
		}
		if out, _ := run("/sbin/ifconfig", tunName); strings.Contains(out, "UP") && strings.Contains(out, "inet 172.19.0.1") {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("tunnel interface did not come up")
		}
		time.Sleep(300 * time.Millisecond)
	}
	pr := probeExit("")
	s.mu.Lock()
	s.probe = pr
	s.lastOK = time.Now()
	s.mu.Unlock()
	if pr.Error != "" {
		s.logf("warn", "post-connect probe: %s", pr.Error)
	}
	s.set("connected", fmt.Sprintf("exit %s via %s", pr.IP, p.Server))
	return nil
}

var nsRe = regexp.MustCompile(`nameserver\[\d+\]\s*:\s*(\d+\.\d+\.\d+\.\d+)`)

// systemDNS returns the resolvers the OS got from the network (ISP/DHCP),
// used as the domestic resolver when the user has not chosen one.
func systemDNS(ni NetInfo) []string {
	out, _ := run("/usr/sbin/scutil", "--dns")
	var res []string
	seen := map[string]bool{}
	for _, m := range nsRe.FindAllStringSubmatch(out, -1) {
		ip := m[1]
		if !seen[ip] && !strings.HasPrefix(ip, "127.") && !strings.HasPrefix(ip, "172.19.0.") {
			seen[ip] = true
			res = append(res, ip)
		}
	}
	if len(res) == 0 && ni.Gateway != "" {
		res = []string{ni.Gateway}
	}
	if len(res) > 3 {
		res = res[:3]
	}
	return res
}

// watch returns false when the user disconnected, true to reconnect.
func (s *Supervisor) watch(c chan struct{}, st Settings) bool {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	failedSince := time.Time{}
	for {
		select {
		case <-c:
			return false
		case <-t.C:
		}
		s.mu.Lock()
		en, sb, cur := s.engine, s.sb, s.ni
		s.mu.Unlock()
		if !en.alive() {
			s.logf("warn", "engine exited")
			s.teardown(false)
			return true
		}
		if !sb.alive() {
			s.logf("warn", "routing engine exited")
			s.teardown(false)
			return true
		}
		if ni, err := detectNet(); err != nil {
			s.set("waiting", "network lost: "+err.Error())
			s.teardown(false)
			return true
		} else if !sameNet(ni, cur) {
			s.logf("info", "network changed %s/%s -> %s/%s", cur.Iface, cur.IP, ni.Iface, ni.IP)
			s.teardown(false)
			return true
		}
		var stat struct {
			Sessions []struct {
				State string `json:"state"`
			} `json:"sessions"`
		}
		if getJSON(s.ec, "/v1/status", &stat) == nil && len(stat.Sessions) > 0 {
			if stat.Sessions[0].State == "healthy" || stat.Sessions[0].State == "degraded" {
				failedSince = time.Time{}
				s.mu.Lock()
				s.lastOK = time.Now()
				s.mu.Unlock()
				if s.state != "connected" {
					s.set("connected", "recovered")
				}
			} else {
				if failedSince.IsZero() {
					failedSince = time.Now()
					s.set("reconnecting", "transport session "+stat.Sessions[0].State)
				}
				if time.Since(failedSince) > 60*time.Second {
					s.logf("warn", "session unrecovered for 60s; restarting")
					s.teardown(false)
					return true
				}
			}
		}
	}
}

// ---- crash-safe state -----------------------------------------------------

var stateFile = "/var/db/paqetiyoos-state.json"

func saveState(p *pfState) {
	b, _ := json.Marshal(p)
	os.WriteFile(stateFile, b, 0o600)
}

// recoverState removes anything a previous helper left behind (stale anchor,
// pf token, orphan processes) before a new connection is made.
func recoverState() {
	var st pfState
	if b, err := os.ReadFile(stateFile); err == nil {
		json.Unmarshal(b, &st)
	}
	pfClear(&st)
	os.Remove(stateFile)
	for _, n := range []string{"sing-box", "paqetiyoos"} {
		run("/usr/bin/pkill", "-x", n)
	}
}

// ---- rule sets ------------------------------------------------------------

var ruleSources = map[string]string{
	"geoip-ir.srs":   "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geoip-ir.srs",
	"geosite-ir.srs": "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-ir.srs",
}

type RuleInfo struct {
	File    string `json:"file"`
	SHA256  string `json:"sha256"`
	Bytes   int    `json:"bytes"`
	Updated int64  `json:"updated"`
	Source  string `json:"source"`
}

// updateRules downloads the maintained Iranian rule sets, verifies the sing-box
// binary-format header and size sanity, and swaps them in atomically. The old
// file is kept on any failure.
func updateRules() ([]RuleInfo, error) {
	dir := filepath.Join(supportDir, "rules")
	os.MkdirAll(dir, 0o755)
	var infos []RuleInfo
	cl := &http.Client{Timeout: 60 * time.Second}
	for name, url := range ruleSources {
		r, err := cl.Get(url)
		if err != nil {
			return infos, fmt.Errorf("%s: %v", name, err)
		}
		b, _ := io.ReadAll(io.LimitReader(r.Body, 16<<20))
		r.Body.Close()
		if r.StatusCode != 200 || len(b) < 1000 || string(b[:3]) != "SRS" {
			return infos, fmt.Errorf("%s: rejected (status %d, %d bytes, header ok=%v)", name, r.StatusCode, len(b), len(b) > 3 && string(b[:3]) == "SRS")
		}
		tmp := filepath.Join(dir, name+".new")
		if err := os.WriteFile(tmp, b, 0o644); err != nil {
			return infos, err
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			return infos, err
		}
		h := sha256.Sum256(b)
		infos = append(infos, RuleInfo{name, hex.EncodeToString(h[:]), len(b), time.Now().Unix(), url})
	}
	writeJSONTo(filepath.Join(dir, "manifest.json"), infos)
	return infos, nil
}

func writeJSONTo(path string, v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	os.WriteFile(path, b, 0o644)
}

func loadRuleManifest() []RuleInfo {
	var r []RuleInfo
	if b, err := os.ReadFile(filepath.Join(supportDir, "rules", "manifest.json")); err == nil {
		json.Unmarshal(b, &r)
	}
	return r
}
