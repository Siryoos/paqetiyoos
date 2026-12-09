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
	s.setLocked(state, detail)
	s.mu.Unlock()
	s.logf("info", "state=%s %s", state, detail)
}

// setLocked is set for callers that already hold s.mu.
func (s *Supervisor) setLocked(state, detail string) {
	if s.state != state {
		s.since = time.Now()
	}
	s.state, s.detail = state, detail
	if state == "connected" {
		s.hint = ""
	}
}

func (s *Supervisor) failHint(err error) {
	s.mu.Lock()
	s.hint = explain(err.Error())
	s.mu.Unlock()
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

// ---- crash-safe state -----------------------------------------------------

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
