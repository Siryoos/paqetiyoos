package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

// Fixed locations. The helper runs as root; everything it stores is 0600/0700.
var (
	supportDir = "/Library/Application Support/Paqetiyoos"
	logDir     = "/Library/Logs/Paqetiyoos"
	runDir     = "/var/run/paqetiyoos"
)

const (
	tunName    = "utun233"
	socksAddr  = "127.0.0.1:1080"
	anchorName = "com.apple/paqetiyoos"
)

// PAQETIYOOS_TEST_ROOT redirects every path into a scratch directory so the
// API/GUI wiring can be exercised without root. Never set in production.
func init() {
	if r := os.Getenv("PAQETIYOOS_TEST_ROOT"); r != "" {
		supportDir, logDir, runDir = r+"/support", r+"/logs", r+"/run"
		binDir, engineSock, stateFile = r+"/bin", r+"/run/engine.sock", r+"/state.json"
	}
}

// Profile is the transport endpoint. The key never leaves root-owned storage
// and is never returned by the API.
type Profile struct {
	Name      string `json:"name"`
	Server    string `json:"server"`           // ip:port of the Paqetiyoos listener
	Key       string `json:"key,omitempty"`    // KCP secret
	Block     string `json:"block"`            // aes | aes-128-gcm | ...
	Exit      string `json:"exit"`             // default exit tag
	LocalPort int    `json:"local_port"`       // fixed raw-TCP source port
	Sndwnd    int    `json:"sndwnd,omitempty"` // 0 = engine default
	Rcvwnd    int    `json:"rcvwnd,omitempty"`
	MTU       int    `json:"mtu,omitempty"`
}

// Settings are the user-controlled switches shown in the GUI.
type Settings struct {
	IranSplit        bool     `json:"iran_split"`
	KillSwitch       bool     `json:"kill_switch"`
	AutoReconnect    bool     `json:"auto_reconnect"`
	ConnectOnStart   bool     `json:"connect_on_start"`
	DomesticDNS      []string `json:"domestic_dns"`      // empty = ISP/DHCP resolvers captured at connect time
	InternationalDNS string   `json:"international_dns"` // DoH server IP, resolved through the tunnel
	AlwaysDirect     []string `json:"always_direct"`     // CIDRs or domain suffixes that never enter the tunnel
	LANDirect        bool     `json:"lan_direct"`
}

func defaultSettings() Settings {
	return Settings{IranSplit: true, KillSwitch: true, AutoReconnect: true, LANDirect: true,
		InternationalDNS: "1.1.1.1"}
}

var (
	cfgMu    sync.Mutex
	tagRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)
	domainRe = regexp.MustCompile(`^\.?[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
)

func readJSON(name string, v any) error {
	b, err := os.ReadFile(filepath.Join(supportDir, name))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(name string, v any) error {
	if err := os.MkdirAll(supportDir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	tmp := filepath.Join(supportDir, name+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(supportDir, name))
}

func loadSettings() Settings {
	s := defaultSettings()
	if err := readJSON("settings.json", &s); err != nil {
		return defaultSettings()
	}
	return s
}

func loadProfile() (Profile, error) {
	var p Profile
	err := readJSON("profile.json", &p)
	return p, err
}

func (p *Profile) validate() error {
	if p.Server == "" {
		return fmt.Errorf("server address is required")
	}
	if _, _, err := splitHostPortIP(p.Server); err != nil {
		return err
	}
	if p.Key == "" {
		return fmt.Errorf("key is required")
	}
	if p.Block == "" {
		p.Block = "aes-128-gcm"
	}
	if p.LocalPort == 0 {
		p.LocalPort = 32101
	}
	if p.LocalPort < 1024 || p.LocalPort > 65535 {
		return fmt.Errorf("local_port out of range")
	}
	if p.Exit != "" && !tagRe.MatchString(p.Exit) {
		return fmt.Errorf("bad exit tag")
	}
	return nil
}

func (s *Settings) validate() error {
	for _, d := range s.DomesticDNS {
		if !isIP(d) {
			return fmt.Errorf("domestic dns %q is not an IP", d)
		}
	}
	if s.InternationalDNS != "" && !isIP(s.InternationalDNS) {
		return fmt.Errorf("international dns must be an IP")
	}
	for _, d := range s.AlwaysDirect {
		if !isCIDR(d) && !domainRe.MatchString(d) {
			return fmt.Errorf("always_direct entry %q is neither CIDR nor domain suffix", d)
		}
	}
	return nil
}
