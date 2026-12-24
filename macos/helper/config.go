package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Fixed locations. The helper runs as root; everything it stores is 0600/0700.
var (
	supportDir = "/Library/Application Support/Paqetiyoos"
	logDir     = "/Library/Logs/Paqetiyoos"
	runDir     = "/var/run/paqetiyoos"
)

const (
	tunName     = "utun233"
	socksAddr   = "127.0.0.1:1080"
	anchorName  = "com.apple/paqetiyoos"
	egressGroup = "_paqetiyoos"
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
	Mode      string `json:"kcp_mode,omitempty"` // empty = fast

	// Set by importing a portable profile. The token is a secret like Key.
	AccountID    string   `json:"account_id,omitempty"`
	AccountToken string   `json:"account_token,omitempty"`
	TLSPins      []string `json:"tls_spki_sha256,omitempty"`
}

// Mode is one of three documented, testable networking policies.
//
//   - "smart":    daily use on Iranian networks. Iranian domains/IPs go direct
//     via the local ISP; international TCP uses the tunnel. Direct
//     exceptions are intentional and authorized.
//   - "strict":   maximum network privacy. Iran split tunneling is disabled;
//     all supported traffic uses the tunnel; DNS is protected;
//     UDP/QUIC and IPv6 are blocked where they cannot be safely
//     transported; existing external connections are reset on exit
//     changes so new connections use the selected network identity.
//   - "lockdown": strict plus independently enforced fail-closed protection:
//     the kill switch survives helper, GUI and transport crashes;
//     protection is restored on startup, sleep/wake and reconnect;
//     only an explicit user action disables it.
type Mode string

const (
	ModeSmart    Mode = "smart"
	ModeStrict   Mode = "strict"
	ModeLockdown Mode = "lockdown"
)

var validModes = map[Mode]bool{ModeSmart: true, ModeStrict: true, ModeLockdown: true}

// Settings are the user-controlled switches shown in the GUI.
type Settings struct {
	Mode             Mode     `json:"mode"` // smart | strict | lockdown
	IranSplit        bool     `json:"iran_split"`
	KillSwitch       bool     `json:"kill_switch"`
	AutoReconnect    bool     `json:"auto_reconnect"`
	ConnectOnStart   bool     `json:"connect_on_start"`
	DomesticDNS      []string `json:"domestic_dns"`      // empty = ISP/DHCP resolvers captured at connect time
	InternationalDNS string   `json:"international_dns"` // DoH server IP, resolved through the tunnel
	AlwaysDirect     []string `json:"always_direct"`     // CIDRs or domain suffixes that never enter the tunnel
}

func defaultSettings() Settings {
	return Settings{IranSplit: true, KillSwitch: true, AutoReconnect: true,
		InternationalDNS: "1.1.1.1"}
}

// modePolicy returns the effective toggles for a mode. An empty mode means
// "no mode selected yet": existing per-toggle values are preserved and no
// override is applied. The GUI always selects an explicit mode.
func modePolicy(m Mode) (iranSplit, killSwitch, autoReconnect bool) {
	switch m {
	case ModeStrict, ModeLockdown:
		return false, true, true
	case ModeSmart:
		return true, true, true
	default:
		return true, true, true
	}
}

// lockdownIndependent reports whether the mode requires the kill switch to be
// enforced independently of the helper process (surviving helper crashes).
func lockdownIndependent(m Mode) bool { return m == ModeLockdown }

var (
	cfgMu   sync.Mutex
	tagRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)
	labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// validDomainSuffix accepts a DNS suffix (leading dot allowed): one or more
// labels, each 1-63 chars of a-z 0-9 -, not starting/ending with a hyphen.
func validDomainSuffix(d string) bool {
	d = strings.TrimPrefix(d, ".")
	if len(d) == 0 || len(d) > 253 {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if !labelRe.MatchString(l) {
			return false
		}
	}
	return true
}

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
	// The mode is the source of truth. Derive the toggles from it so a saved
	// strict/lockdown configuration always enforces its policy regardless of
	// what individual toggles may have been set to before the mode existed.
	if s.Mode != "" {
		iranSplit, killSwitch, autoReconnect := modePolicy(s.Mode)
		s.IranSplit = iranSplit
		s.KillSwitch = killSwitch
		s.AutoReconnect = autoReconnect
	}
	return s
}

func loadProfile() (Profile, error) {
	var p Profile
	err := readJSON("profile.json", &p)
	return p, err
}

var (
	keyRe    = regexp.MustCompile(`^[A-Za-z0-9+/=_.-]{8,128}$`)
	nameRe   = regexp.MustCompile(`^[A-Za-z0-9 ._-]{0,64}$`)
	acctRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	pinRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	secretRe = regexp.MustCompile(`^[!-~]{1,256}$`) // printable, no spaces
	kcpModes = map[string]bool{"": true, "normal": true, "fast": true, "fast2": true, "fast3": true}
	blockOK  = map[string]bool{"aes": true, "aes-128": true, "aes-128-gcm": true, "aes-192": true, "salsa20": true}
)

// validate is strict on purpose: these values are rendered into the config of
// a root process, so nothing outside a tight charset/range may pass.
func (p *Profile) validate() error {
	if p.Server == "" {
		return fmt.Errorf("server address is required")
	}
	a, port, err := splitHostPortIP(p.Server)
	if err != nil {
		return err
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("server port out of range")
	}
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.Is6() {
		return fmt.Errorf("server must be a unicast IPv4 address")
	}
	if p.Block == "" {
		p.Block = "aes-128-gcm"
	}
	if p.AccountID != "" || p.AccountToken != "" {
		if !acctRe.MatchString(p.AccountID) {
			return fmt.Errorf("account id is invalid")
		}
		if !secretRe.MatchString(p.AccountToken) || len(p.AccountToken) > 255 {
			return fmt.Errorf("account token is missing or invalid")
		}
		if len(p.TLSPins) == 0 {
			return fmt.Errorf("an account needs the TLS key pin of its server")
		}
		if p.Block != "aes-128-gcm" {
			return fmt.Errorf("an account needs the aes-128-gcm cipher")
		}
		if !secretRe.MatchString(p.Key) || len(p.Key) < 32 {
			return fmt.Errorf("key is required (32-256 printable characters)")
		}
	} else if !keyRe.MatchString(p.Key) {
		return fmt.Errorf("key is required (8-128 characters from A-Z a-z 0-9 + / = _ . -)")
	}
	if !blockOK[p.Block] {
		return fmt.Errorf("unsupported cipher %q", p.Block)
	}
	if len(p.TLSPins) > 2 {
		return fmt.Errorf("at most 2 TLS key pins")
	}
	for _, pin := range p.TLSPins {
		if !pinRe.MatchString(pin) {
			return fmt.Errorf("a TLS key pin must be 64 lowercase hex characters")
		}
	}
	if !kcpModes[p.Mode] {
		return fmt.Errorf("unsupported kcp mode")
	}
	if !nameRe.MatchString(p.Name) {
		return fmt.Errorf("profile name has unsupported characters")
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
	if (p.Sndwnd != 0 && (p.Sndwnd < 32 || p.Sndwnd > 65535)) || (p.Rcvwnd != 0 && (p.Rcvwnd < 32 || p.Rcvwnd > 65535)) {
		return fmt.Errorf("window size out of range (32-65535)")
	}
	if p.MTU != 0 && (p.MTU < 576 || p.MTU > 1500) {
		return fmt.Errorf("mtu out of range (576-1500)")
	}
	return nil
}

func (s *Settings) validate() error {
	if s.Mode != "" && !validModes[s.Mode] {
		return fmt.Errorf("invalid mode %q: must be smart, strict or lockdown", s.Mode)
	}
	if len(s.DomesticDNS) > 8 {
		return fmt.Errorf("at most 8 domestic resolvers")
	}
	for _, d := range s.DomesticDNS {
		if !isIP(d) {
			return fmt.Errorf("domestic dns %q is not an IP", d)
		}
		if a, err := netip.ParseAddr(d); err == nil && (a.IsUnspecified() || a.IsMulticast()) {
			return fmt.Errorf("domestic dns %q is not a unicast address", d)
		}
	}
	if s.InternationalDNS != "" {
		a, err := netip.ParseAddr(s.InternationalDNS)
		if err != nil {
			return fmt.Errorf("international dns must be an IP")
		}
		if a.IsUnspecified() || a.IsMulticast() {
			return fmt.Errorf("international dns must be a unicast address")
		}
	}
	if len(s.AlwaysDirect) > 512 {
		return fmt.Errorf("too many always_direct entries (max 512)")
	}
	for _, d := range s.AlwaysDirect {
		if len(d) > 253 {
			return fmt.Errorf("always_direct entry too long")
		}
		if isCIDR(d) {
			p, _ := netip.ParsePrefix(d)
			if !p.Addr().Is4() {
				return fmt.Errorf("always_direct %q: only IPv4 CIDRs are supported (IPv6 is rejected by policy)", d)
			}
			if p.Bits() == 0 {
				return fmt.Errorf("always_direct %q would send everything direct; refusing", d)
			}
		} else if !validDomainSuffix(d) {
			return fmt.Errorf("always_direct entry %q is neither CIDR nor domain suffix", d)
		}
	}
	return nil
}
