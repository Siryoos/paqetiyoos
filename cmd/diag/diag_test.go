package diag

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"paqet/internal/profile"
)

func TestReportHasNoSecrets(t *testing.T) {
	const key, token, id = "0123456789abcdef0123456789abcdef-CANARY", "tok-CANARY-value", "acct-CANARY"
	pin := strings.Repeat("ab", 32)
	p, err := profile.Parse(strings.NewReader(`{"format":"paqet-profile","version":1,"name":"n",
"server":{"addr":"198.51.100.7:9443","tls_spki_sha256":["` + pin + `"]},
"transport":{"protocol":"kcp","conn":1,"mode":"fast","mtu":1350,"block":"aes-128-gcm","key":"` + key + `"},
"account":{"id":"` + id + `","token":"` + token + `"},"exit":"","expires_at":null}`))
	if err != nil {
		t.Fatal(err)
	}
	u := profile.Uplink{Interface: "no-such-if", Addr: netip.MustParseAddr("192.0.2.10"), RouterMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
	dir := filepath.Join(t.TempDir(), "paqet")
	path, err := profile.Install(p, u, dir, profile.Options{})
	if err != nil {
		t.Fatal(err)
	}
	report := func() string {
		t.Helper()
		var b bytes.Buffer
		if err := Run(context.Background(), &b, path); err != nil {
			t.Fatal(err)
		}
		if !json.Valid(b.Bytes()) {
			t.Fatalf("not JSON:\n%s", &b)
		}
		for _, bad := range []string{key, token, id, pin, "CANARY", "198.51.100.7", "192.0.2.10", "02:00:00:00:00:01"} {
			if strings.Contains(b.String(), bad) {
				t.Errorf("the report contains %q:\n%s", bad, &b)
			}
		}
		return b.String()
	}
	if out := report(); !strings.Contains(out, `"secret_token"`) || !strings.Contains(out, "store: ") {
		t.Errorf("secrets are not reported on:\n%s", out)
	}
	// a file that no longer parses must not be quoted either
	b, _ := os.ReadFile(path)
	os.WriteFile(path, append(b, []byte("\n  token: \""+token+"\n: [")...), 0o600)
	report()
}

func TestRedact(t *testing.T) {
	in := `{"a":"x C:\\Users\\me\\paqet y","b":"2001:db8::17 and fe80::1:2:3:4","t":"2030-01-01T10:20:30Z","m":"AA-BB-CC-00-11-22","v":"1.3.0"}`
	out := Redact(in, []string{`C:\Users\me\paqet`, "", "ab"})
	if strings.Contains(out, "Users") || strings.Contains(out, "2001:db8") || strings.Contains(out, "fe80") || strings.Contains(out, "AA-BB") {
		t.Errorf("not redacted: %s", out)
	}
	if !strings.Contains(out, "2030-01-01T10:20:30Z") || !strings.Contains(out, "1.3.0") {
		t.Errorf("harmless text removed: %s", out)
	}
}
