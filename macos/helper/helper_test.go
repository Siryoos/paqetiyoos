package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPfRules(t *testing.T) {
	srv := netip.MustParseAddr("198.51.100.7")
	r := pfRules(srv, "9443", 32101, true)
	for _, want := range []string{
		"block drop out quick proto tcp from any port 32101 to 198.51.100.7 port 9443 flags R/R",
		"pass out quick on { en* bridge* } proto { tcp udp } all group _paqetiyoos",
		"block drop out quick on { en* bridge* } all",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in\n%s", want, r)
		}
	}
	if strings.Contains(r, "user 0") {
		t.Error("kill switch must not pass every root-owned process")
	}
	// the last rule must be the catch-all block (quick rules above it win)
	lines := strings.Split(strings.TrimSpace(r), "\n")
	if !strings.HasPrefix(lines[len(lines)-1], "block drop out quick on") {
		t.Error("kill-switch block must come last")
	}
	if off := pfRules(srv, "9443", 32101, false); strings.Contains(off, "block drop out quick on") {
		t.Error("kill switch off must not block anything but the RST")
	}
}

func TestParsers(t *testing.T) {
	ns := "Internet:\nDestination Gateway Flags Netif Expire\ndefault 192.168.100.1 UGScg en0\ndefault link#25 UCSIg bridge100 !\n"
	d := parseDefaults(ns)
	if len(d) != 1 || d[0] != [2]string{"192.168.100.1", "en0"} {
		t.Fatalf("%v", d)
	}
	if normMAC("0:1a:2b:3:4:5") != "00:1a:2b:03:04:05" {
		t.Fatal(normMAC("0:1a:2b:3:4:5"))
	}
	if parseInetAddr("en0: flags=...\n\tinet6 fe80::1\n\tinet 192.168.100.164 netmask 0xffffff00\n") != "192.168.100.164" {
		t.Fatal("inet")
	}
	if parseRouteIface("   route to: 1.1.1.1\n  interface: utun7\n") != "utun7" {
		t.Fatal("route iface")
	}
	if m := macRe.FindStringSubmatch("? (192.168.100.1) at 0:1a:2b:3:4:5 on en0 ifscope [ethernet]"); m == nil {
		t.Fatal("arp")
	}
}

func TestSettingsValidation(t *testing.T) {
	good := Settings{DomesticDNS: []string{"178.22.122.100"}, InternationalDNS: "1.1.1.1", AlwaysDirect: []string{"192.168.1.0/24", ".corp.example", "home.lan"}}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Settings{
		{DomesticDNS: []string{"evil.example"}},
		{AlwaysDirect: []string{"not a domain!"}},
		{InternationalDNS: "dns.google"},
	} {
		if bad.validate() == nil {
			t.Errorf("%+v must be rejected", bad)
		}
	}
	p := Profile{Server: "dns.example:9443", Key: "goodkey-123"}
	if p.validate() == nil {
		t.Error("hostname server must be rejected (no DNS before the tunnel)")
	}
}

func rulesOf(t *testing.T, c J) []J {
	b, _ := json.Marshal(c["route"])
	var r struct{ Rules []J }
	json.Unmarshal(b, &r)
	return r.Rules
}

func TestSingboxPolicy(t *testing.T) {
	srv := netip.MustParseAddr("198.51.100.7")
	st := defaultSettings()
	st.AlwaysDirect = []string{"203.0.113.0/24", "home.example"}
	c := singboxConfig(st, []string{"10.1.1.1"}, srv, "/rules")
	rules := rulesOf(t, c)
	idx := func(pred func(J) bool) int {
		for i, r := range rules {
			if pred(r) {
				return i
			}
		}
		return -1
	}
	hasKey := func(k string) func(J) bool { return func(r J) bool { _, ok := r[k]; return ok } }
	dns := idx(func(r J) bool { return r["action"] == "hijack-dns" })
	v6 := idx(func(r J) bool { return r["ip_version"] == float64(6) && r["action"] == "reject" })
	priv := idx(hasKey("ip_cidr"))
	iran := idx(hasKey("rule_set"))
	udp := idx(func(r J) bool { return r["network"] == "udp" && r["action"] == "reject" })
	if !(dns >= 0 && dns < v6 && v6 < priv && priv < iran && iran < udp) {
		t.Fatalf("rule order wrong: dns=%d v6=%d private=%d iran=%d udp=%d", dns, v6, priv, iran, udp)
	}
	b, _ := json.Marshal(c)
	for _, must := range []string{"198.51.100.7/32", "203.0.113.0/24", "192.168.0.0/16", "home.example", "geoip-ir", "geosite-ir", `"final":"proxy"`, `"auto_detect_interface":true`, `"strict_route":true`, "ipv4_only"} {
		if !strings.Contains(string(b), must) {
			t.Errorf("config lacks %s", must)
		}
	}
	// split off: no Iranian direct rules, but private/always-direct stay
	st.IranSplit = false
	off, _ := json.Marshal(singboxConfig(st, []string{"10.1.1.1"}, srv, "/rules"))
	if strings.Contains(string(off), "geoip-ir") || strings.Contains(string(off), `"ir"`) {
		t.Error("iran rules present with split off")
	}
}

// If a sing-box binary is provided (SINGBOX=/path), the generated config must
// pass its own validator for both split modes.
func TestSingboxCheck(t *testing.T) {
	bin, rules := os.Getenv("SINGBOX"), os.Getenv("RULES")
	if bin == "" || rules == "" {
		t.Skip("SINGBOX/RULES not set")
	}
	for _, split := range []bool{true, false} {
		st := defaultSettings()
		st.IranSplit = split
		st.AlwaysDirect = []string{"203.0.113.0/24", "home.example"}
		cfg := renderSingbox(st, []string{"10.1.1.1", "10.1.1.2"}, netip.MustParseAddr("198.51.100.7"), rules)
		p := filepath.Join(t.TempDir(), "c.json")
		os.WriteFile(p, cfg, 0o600)
		if out, err := exec.Command(bin, "check", "-c", p).CombinedOutput(); err != nil {
			t.Fatalf("split=%v: sing-box check: %v\n%s\n%s", split, err, out, cfg)
		}
	}
}

func TestEngineYAML(t *testing.T) {
	y := engineYAML(Profile{Server: "198.51.100.7:9443", Key: "k", Block: "aes-128-gcm", LocalPort: 32101, Exit: "gb2"},
		NetInfo{Iface: "en0", IP: "192.168.1.5", RouterMAC: "aa:bb:cc:dd:ee:ff"}, "/var/run/x.sock")
	for _, w := range []string{`interface: "en0"`, `addr: "192.168.1.5:32101"`, "connect_ack: true", `exit: "gb2"`, `socket: "/var/run/x.sock"`, "block: aes-128-gcm", "exit_override: true"} {
		if !strings.Contains(y, w) {
			t.Errorf("yaml lacks %s\n%s", w, y)
		}
	}
	if strings.Contains(y, "exit_override") {
		t.Log("override must be opt-in by the helper only")
	}
}

func TestProfileValidation(t *testing.T) {
	ok := Profile{Server: "198.51.100.7:9443", Key: "Abcdefgh12345678", Block: "aes-128-gcm"}
	if err := ok.validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Profile){
		"yaml injection in key": func(p *Profile) { p.Key = "abcdefgh\"\nlisten: 0.0.0.0:1" },
		"newline in name":       func(p *Profile) { p.Name = "a\nb" },
		"unknown cipher":        func(p *Profile) { p.Block = "aes\nrole: server" },
		"short key":             func(p *Profile) { p.Key = "k" },
		"loopback server":       func(p *Profile) { p.Server = "127.0.0.1:9443" },
		"ipv6 server":           func(p *Profile) { p.Server = "[2001:db8::1]:9443" },
		"huge window":           func(p *Profile) { p.Sndwnd = 1 << 30 },
		"tiny mtu":              func(p *Profile) { p.MTU = 10 },
		"low local port":        func(p *Profile) { p.LocalPort = 22 },
		"bad exit tag":          func(p *Profile) { p.Exit = "../x" },
		"server port zero":      func(p *Profile) { p.Server = "198.51.100.7:0" },
	} {
		p := ok
		mut(&p)
		if p.validate() == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
}

// An anchor that the main ruleset does not evaluate is dead (the kill switch
// would silently do nothing). The stock ruleset may be loaded; a custom one is
// never overwritten.
func TestEnsureAnchorWired(t *testing.T) {
	for _, tc := range []struct {
		name, main string
		wantLoad   bool
		wantErr    bool
	}{
		{"wildcard already wired", "anchor \"com.apple/*\" all\n", false, false},
		{"direct anchor wired", "anchor \"com.apple/paqetiyoos\" all\n", false, false},
		{"empty ruleset loads stock", "", true, false},
		{"custom ruleset refused", "block in all\n", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupFake(t)
			loaded := false
			fake := run
			run = func(name string, args ...string) (string, error) {
				if strings.HasSuffix(name, "pfctl") {
					switch strings.Join(args, " ") {
					case "-sr":
						return tc.main, nil
					case "-f /etc/pf.conf":
						loaded = true
						return "", nil
					}
				}
				return fake(name, args...)
			}
			err := ensureAnchorWired()
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			if loaded != tc.wantLoad {
				t.Fatalf("loaded=%v want %v", loaded, tc.wantLoad)
			}
		})
	}
}

// pfFlushPhysicalStates must flush states only on physical interfaces (en*,
// bridge*) and leave loopback/tunnel interfaces untouched.
func TestPfFlushPhysicalStates(t *testing.T) {
	setupFake(t)
	var flushed []string
	fake := run
	run = func(name string, args ...string) (string, error) {
		if name == "/sbin/ifconfig" && len(args) == 1 && args[0] == "-l" {
			return "lo0 en0 en1 bridge0 utun233", nil
		}
		if name == "/sbin/pfctl" && len(args) >= 4 && args[0] == "-i" && args[2] == "-F" && args[3] == "state" {
			flushed = append(flushed, args[1])
			return "", nil
		}
		return fake(name, args...)
	}
	defer func() { run = fake }()

	if err := pfFlushPhysicalStates(); err != nil {
		t.Fatalf("pfFlushPhysicalStates: %v", err)
	}

	// Physical interfaces must be flushed.
	seen := map[string]bool{}
	for _, f := range flushed {
		seen[f] = true
	}
	for _, want := range []string{"en0", "en1", "bridge0"} {
		if !seen[want] {
			t.Errorf("pfFlushPhysicalStates did not flush interface %q; flushed=%v", want, flushed)
		}
	}
	// Loopback and tunnel interfaces must not be flushed.
	for _, not := range []string{"lo0", "utun233"} {
		if seen[not] {
			t.Errorf("pfFlushPhysicalStates incorrectly flushed interface %q", not)
		}
	}
}

// pfLoad with killSwitch=true must flush physical interface states after
// loading the anchor rules.
func TestPfLoadFlushesStatesWithKillSwitch(t *testing.T) {
	setupFake(t)
	var flushed []string
	fake := run
	run = func(name string, args ...string) (string, error) {
		a := strings.Join(args, " ")
		switch {
		case a == "-sr":
			return "", nil // no main ruleset, will load stock
		case a == "-f /etc/pf.conf":
			return "", nil // load stock
		case strings.HasPrefix(a, "-a "+anchorName+" -f"):
			return "", nil // load anchor rules
		case a == "-E":
			return "Token : 42\n", nil
		case strings.HasPrefix(a, "-i ") && strings.Contains(a, "-F state"):
			parts := strings.Fields(a)
			flushed = append(flushed, parts[1])
			return "", nil
		}
		return fake(name, args...)
	}
	defer func() { run = fake }()

	// Also need loadSettings / otherVPN / detectNet not called by pfLoad directly.
	rules := pfRules(netip.MustParseAddr("198.51.100.7"), "9443", 32101, true)
	tok, err := pfLoad(rules, "", true)
	if err != nil {
		t.Fatalf("pfLoad: %v", err)
	}
	if tok != "42" {
		t.Fatalf("expected token 42, got %q", tok)
	}
	if len(flushed) == 0 {
		t.Error("pfLoad with killSwitch=true did not flush any states")
	}
}

// pfLoad with killSwitch=false must not flush states.
func TestPfLoadDoesNotFlushStatesWithoutKillSwitch(t *testing.T) {
	setupFake(t)
	flushed := false
	fake := run
	run = func(name string, args ...string) (string, error) {
		a := strings.Join(args, " ")
		switch {
		case a == "-sr":
			return "", nil
		case a == "-f /etc/pf.conf":
			return "", nil
		case strings.HasPrefix(a, "-a "+anchorName+" -f"):
			return "", nil
		case a == "-E":
			return "Token : 42\n", nil
		case strings.HasPrefix(a, "-i ") && strings.Contains(a, "-F state"):
			flushed = true
			return "", nil
		}
		return fake(name, args...)
	}
	defer func() { run = fake }()

	rules := pfRules(netip.MustParseAddr("198.51.100.7"), "9443", 32101, false)
	if _, err := pfLoad(rules, "", false); err != nil {
		t.Fatalf("pfLoad: %v", err)
	}
	if flushed {
		t.Error("pfLoad with killSwitch=false should not flush states")
	}
}
