package conf

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func shaHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestValidateAccounts(t *testing.T) {
	good := shaHex("token-value-123456")
	c := &Conf{Role: "server", Accounts: Accounts{
		Enabled: true,
		Require: true,
		List: []Account{{
			ID: "acct-1", TokenSHA256: good, MaxStreams: 4, BandwidthKbps: 1000,
			ExpiresAt: "2030-01-01T00:00:00Z", AllowedExits: []string{"de-1"},
		}},
	}}
	if errs := c.validateAccounts(); len(errs) != 0 {
		t.Fatalf("valid accounts rejected: %v", errs)
	}
	ac := &c.Accounts.List[0]
	if !ac.HashSet || ac.Expiry.IsZero() || len(ac.Allowed) != 1 {
		t.Fatalf("account runtime fields not populated: %+v", ac)
	}

	dup := &Conf{Role: "server", Accounts: Accounts{Enabled: true, List: []Account{
		{ID: "a", Token: "one-token"},
		{ID: "a", Token: "two-token"},
	}}}
	if errs := dup.validateAccounts(); len(errs) == 0 {
		t.Fatal("duplicate account ids must be rejected")
	} else {
		joined := strings.Join(errStrings(errs), ";")
		if strings.Contains(joined, "one-token") || strings.Contains(joined, "two-token") {
			t.Fatalf("token leaked in validation error: %s", joined)
		}
	}
	if dup.Accounts.List[0].Token != "" {
		t.Fatal("inline token must be wiped after hashing")
	}

	bad := &Conf{Role: "server", Accounts: Accounts{Enabled: true, List: []Account{
		{ID: "a", TokenSHA256: "nothex"},
		{ID: "b", Token: "x", TokenFile: "y"},
		{ID: "c", Token: "x", ExpiresAt: "yesterday"},
		{ID: "d"},
		{ID: "bad id", Token: "x"},
	}}}
	if errs := bad.validateAccounts(); len(errs) < 5 {
		t.Fatalf("expected at least 5 errors, got %v", errs)
	}
	if c := (&Conf{Role: "server", Accounts: Accounts{Require: true}}); len(c.validateAccounts()) == 0 {
		t.Fatal("require without enabled must fail")
	}

	dir := t.TempDir()
	tf := filepath.Join(dir, "token")
	if err := os.WriteFile(tf, []byte("file-token-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cl := &Conf{Role: "client", Account: ClientAccount{ID: "acct-1", TokenFile: tf}}
	if errs := cl.validateAccounts(); len(errs) != 0 {
		t.Fatalf("client account rejected: %v", errs)
	}
	if cl.Account.Token != "file-token-value" {
		t.Fatalf("token_file not resolved: %q", cl.Account.Token)
	}
	partial := &Conf{Role: "client", Account: ClientAccount{ID: "acct-1"}}
	if errs := partial.validateAccounts(); len(errs) == 0 {
		t.Fatal("client account without token must fail")
	}
}

func errStrings(errs []error) []string {
	out := make([]string, len(errs))
	for i, e := range errs {
		out[i] = e.Error()
	}
	return out
}

func serverKCPForStrict(dir string) *KCP {
	k := &KCP{Mode: "fast", MTU: 1350, Rcvwnd: 1024, Sndwnd: 1024, Block_: "aes-128-gcm", ReplayGuard: true, KeyFile: filepath.Join(dir, "key"), Smuxbuf: 4 * 1024 * 1024, Streambuf: 2 * 1024 * 1024}
	return k
}

func TestStrictSecurityProfile(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	if err := os.WriteFile(keyPath, []byte("0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, key, _ := writeTestCert(t, dir)
	base := func() *Conf {
		return &Conf{
			Role:      "server",
			Security:  Security{Strict: true},
			Accounts:  Accounts{Enabled: true, Require: true, List: []Account{{ID: "a", Token: "tok"}}},
			Transport: Transport{Protocol: "kcp", Conn: 1, KCP: serverKCPForStrict(dir), TLS: TLS{Enabled: true, CertFile: cert, KeyFile: key}},
		}
	}
	c := base()
	if errs := c.validateAccounts(); len(errs) != 0 {
		t.Fatal(errs)
	}
	if errs := c.Transport.validate(); len(errs) != 0 {
		t.Fatalf("kcp validation: %v", errs)
	}
	if errs := c.validateSecurity(); len(errs) != 0 {
		t.Fatalf("valid strict config rejected: %v", errs)
	}
	if c.Transport.KCP.Key != "0123456789abcdef0123456789abcdef" {
		t.Fatal("key_file not loaded/trimmed")
	}

	cases := []struct {
		name string
		mut  func(*Conf)
		want string
	}{
		{"no tls", func(c *Conf) { c.Transport.TLS.Enabled = false }, "transport.tls"},
		{"no tls on client", func(c *Conf) { c.Role = "client"; c.Transport.TLS.Enabled = false }, "transport.tls"},
		{"weak cipher", func(c *Conf) { c.Transport.KCP.Block_ = "aes" }, "authenticated cipher"},
		{"inline key", func(c *Conf) { c.Transport.KCP.Key = "inline"; c.Transport.KCP.KeyFile = "" }, "key_file"},
		{"no replay", func(c *Conf) { c.Transport.KCP.ReplayGuard = false }, "replay_guard"},
		{"no accounts", func(c *Conf) { c.Accounts.Enabled = false; c.Accounts.Require = false }, "accounts.enabled"},
		{"no require", func(c *Conf) { c.Accounts.Require = false }, "accounts.require"},
		{"pprof", func(c *Conf) { c.Metrics.Pprof = true }, "pprof"},
		{"remote metrics", func(c *Conf) { c.Metrics.AllowNonLoopback = true }, "non-loopback"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.mut(c)
			errs := c.validateSecurity()
			found := false
			for _, e := range errs {
				if strings.Contains(e.Error(), tc.want) {
					found = true
				}
			}
			if !found {
				t.Fatalf("want error containing %q, got %v", tc.want, errs)
			}
		})
	}
}

func TestLoadStrictConfigFromYAML(t *testing.T) {
	dir := t.TempDir()
	cert, key, _ := writeTestCert(t, dir)
	keyPath := filepath.Join(dir, "key")
	if err := os.WriteFile(keyPath, []byte("0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokFile, []byte("client-token-123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	yaml := `
role: server
listen:
  addr: "127.0.0.1:9999"
network:
  interface: "` + loopbackName(t) + `"
  guid: "\\Device\\NPF_{01234567-89AB-CDEF-0123-456789ABCDEF}"
  ipv4:
    addr: "127.0.0.1:0"
    router_mac: "00:11:22:33:44:55"
transport:
  protocol: kcp
  conn: 1
  kcp:
    block: aes-128-gcm
    key_file: "` + filepath.ToSlash(keyPath) + `"
    replay_guard: true
  tls:
    enabled: true
    cert_file: "` + filepath.ToSlash(cert) + `"
    key_file: "` + filepath.ToSlash(key) + `"
security:
  strict: true
accounts:
  enabled: true
  require: true
  list:
    - id: "acct-1"
      token_sha256: "` + shaHex("client-token-123456") + `"
      max_streams: 8
metrics:
  listen: "127.0.0.1:0"
health:
  listen: "127.0.0.1:0"
`
	p := filepath.Join(dir, "server.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromFile(p)
	if err != nil {
		t.Fatalf("strict config failed to load: %v", err)
	}
	if cfg.Transport.KCP.Block == nil || cfg.Transport.KCP.TLS == nil || !cfg.Accounts.Enabled || !cfg.Accounts.List[0].HashSet {
		t.Fatalf("runtime fields missing: %+v", cfg)
	}
}

func loopbackName(t *testing.T) string {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			return i.Name
		}
	}
	t.Skip("no loopback interface")
	return ""
}
