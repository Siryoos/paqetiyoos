package profile

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	testKey   = "0123456789abcdef0123456789abcdef-KEY"
	testToken = "tok-SECRET-value"
)

var testPin = strings.Repeat("Ab", 32)

// doc returns a valid document after mut has changed it.
func doc(mut func(m map[string]any)) string {
	m := map[string]any{
		"format": "paqet-profile", "version": 1, "name": "Home",
		"server":    map[string]any{"addr": "198.51.100.7:9443", "tls_spki_sha256": []any{testPin}},
		"transport": map[string]any{"protocol": "kcp", "conn": 1, "mode": "fast", "mtu": 1350, "block": "aes-128-gcm", "key": testKey},
		"account":   map[string]any{"id": "acct-1", "token": testToken},
		"exit":      "direct", "expires_at": nil,
	}
	if mut != nil {
		mut(m)
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func set(path string, v any) func(map[string]any) {
	return func(m map[string]any) {
		k := strings.Split(path, ".")
		for _, s := range k[:len(k)-1] {
			m = m[s].(map[string]any)
		}
		m[k[len(k)-1]] = v
	}
}

func mustParse(t *testing.T, s string) *Profile {
	t.Helper()
	p, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseValid(t *testing.T) {
	p := mustParse(t, doc(nil))
	if p.Account.Token != testToken || p.Transport.Key != testKey || p.Server.TLSSPKISHA256[0] != strings.ToLower(testPin) {
		t.Fatal("fields lost or pin not normalised")
	}
	for _, addr := range []string{"node.example.com:443", "[2001:db8::1]:443"} {
		mustParse(t, doc(set("server.addr", addr)))
	}
	p = mustParse(t, doc(set("expires_at", "2020-01-01T00:00:00Z")))
	if !p.Expired(time.Now()) {
		t.Fatal("expiry ignored")
	}
}

func TestParseRejects(t *testing.T) {
	for name, in := range map[string]string{
		"format":           doc(set("format", "other")),
		"version":          doc(set("version", 2)),
		"name newline":     doc(set("name", "a\nrole: server")),
		"no port":          doc(set("server.addr", "198.51.100.7")),
		"port zero":        doc(set("server.addr", "198.51.100.7:0")),
		"loopback":         doc(set("server.addr", "127.0.0.1:9443")),
		"mapped loopback":  doc(set("server.addr", "[::ffff:127.0.0.1]:9443")),
		"unspecified":      doc(set("server.addr", "0.0.0.0:9443")),
		"host injection":   doc(set("server.addr", "a\"\nrole: server:1")),
		"numeric host":     doc(set("server.addr", "1.2.3:443")),
		"no pin":           doc(set("server.tls_spki_sha256", []any{})),
		"three pins":       doc(set("server.tls_spki_sha256", []any{testPin, testPin, testPin})),
		"short pin":        doc(set("server.tls_spki_sha256", []any{"abcd"})),
		"protocol":         doc(set("transport.protocol", "tcp")),
		"conn":             doc(set("transport.conn", 0)),
		"mode":             doc(set("transport.mode", "manual")),
		"mtu":              doc(set("transport.mtu", 9000)),
		"weak cipher":      doc(set("transport.block", "none")),
		"short key":        doc(set("transport.key", "short")),
		"key with newline": doc(set("transport.key", testKey+"\n")),
		"account id":       doc(set("account.id", "../x")),
		"empty token":      doc(set("account.token", "")),
		"token space":      doc(set("account.token", "a b")),
		"token too long":   doc(set("account.token", strings.Repeat("t", 256))),
		"exit":             doc(set("exit", "../x")),
		"expiry":           doc(set("expires_at", "tomorrow")),
		"unknown field":    doc(set("transport.nodelay", 1)),
		"trailing data":    doc(nil) + "{}",
		"truncated":        doc(nil)[:40],
		"empty":            "",
		"oversized":        doc(nil) + strings.Repeat(" ", maxSize),
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Errors end up in terminals and support tickets.
func TestErrorsNeverRepeatValues(t *testing.T) {
	const canary = "CANARY73"
	for name, in := range map[string]string{
		"key":           doc(set("transport.key", canary)),
		"token":         doc(set("account.token", canary+" x")),
		"token type":    doc(set("account.token", 7373)),
		"unknown field": doc(set("account."+canary, 1)),
		"addr":          doc(set("server.addr", canary)),
		"pin":           doc(set("server.tls_spki_sha256", []any{canary})),
		"format":        doc(set("format", canary)),
		"syntax":        `{"account":{"token":"` + canary + `"` + canary,
	} {
		_, err := Parse(strings.NewReader(in))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), "7373") {
			t.Errorf("%s: value repeated in %q", name, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(doc(nil))
	f.Add("{}")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Parse(strings.NewReader(s))
		if err != nil {
			return
		}
		if _, err := render(p, testUplink(), "/x", true); err != nil {
			t.Fatalf("accepted profile cannot be rendered: %v", err)
		}
	})
}
