package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"

	"paqet/internal/conf"
)

const (
	impKey   = "0123456789abcdef0123456789abcdef-KEY!"
	impToken = "tok-SECRET-value"
)

var impPin = strings.Repeat("ab", 32)

func portable(addr string) string {
	return `{"format":"paqet-profile","version":1,"name":"Home",
"server":{"addr":"` + addr + `","tls_spki_sha256":["` + impPin + `"]},
"transport":{"protocol":"kcp","conn":2,"mode":"fast2","mtu":1300,"block":"aes-128-gcm","key":"` + impKey + `"},
"account":{"id":"acct-1","token":"` + impToken + `"},"exit":"direct","expires_at":null}`
}

func TestEngineYAMLManualProfile(t *testing.T) {
	y, err := engineYAML(Profile{Server: "198.51.100.7:9443", Key: "k\"\nrole: server", Block: "aes-128-gcm", LocalPort: 32101, Exit: "gb2"},
		NetInfo{Iface: "en0", IP: "192.168.1.5", RouterMAC: "aa:bb:cc:dd:ee:ff"}, "/var/run/x.sock", "/run")
	if err != nil {
		t.Fatal(err)
	}
	var c conf.Conf
	if err := yaml.Unmarshal([]byte(y), &c); err != nil {
		t.Fatal(err)
	}
	if c.Role != "client" || c.Transport.KCP.Key != "k\"\nrole: server" {
		t.Fatal("a value changed the document")
	}
	if c.Network.Interface_ != "en0" || c.Network.IPv4.Addr_ != "192.168.1.5:32101" || c.Network.IPv4.RouterMac_ != "aa:bb:cc:dd:ee:ff" ||
		!c.Transport.ConnectAck || c.Transport.Conn != 1 || c.Exit != "gb2" || c.Control.Socket != "/var/run/x.sock" ||
		c.Transport.KCP.Block_ != "aes-128-gcm" || c.Transport.KCP.Mode != "fast" || !c.SOCKS5[0].ExitOverride {
		t.Fatalf("settings lost:\n%s", y)
	}
	if c.Security.Strict || c.Transport.TLS.Enabled || c.Account.ID != "" {
		t.Fatal("a manual profile must keep its previous behaviour")
	}
}

// An imported profile must reach the engine as strict, pinned and complete.
func TestImportedProfileRunsStrict(t *testing.T) {
	p, err := importProfile(strings.NewReader(portable("198.51.100.7:9443")), Profile{LocalPort: 40000})
	if err != nil {
		t.Fatal(err)
	}
	lo := ""
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			lo = i.Name
		}
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, engineTokenFile), nil, 0o644) // a loose leftover
	path, err := writeEngineConfig(p, NetInfo{Iface: lo, IP: "192.168.1.5", RouterMAC: "aa:bb:cc:dd:ee:ff"}, "/tmp/x.sock", dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := conf.LoadFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	k := c.Transport.KCP
	if !c.Security.Strict || k.TLS == nil || c.Transport.TLS.ServerSPKISHA256[0] != impPin || c.Account.ID != "acct-1" ||
		c.Account.Token != impToken || k.Key != impKey || k.Mode != "fast2" || k.MTU != 1300 || c.Network.Port != 40000 || c.Transport.Conn != 1 {
		t.Fatal("imported settings are not active in the engine configuration")
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), impToken) || strings.Contains(string(b), impKey) {
		t.Fatal("secret in engine.yaml")
	}
	for _, f := range []string{"engine.yaml", engineKeyFile, engineTokenFile} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Mode() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}
}

func call(h http.Handler, method, path, body string) (int, string) {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w.Code, w.Body.String()
}

func TestImportStateAndGUISave(t *testing.T) {
	setupFake(t)
	h := newSupervisor().handler()
	code, body := call(h, "POST", "/v1/import", portable("198.51.100.7:9443"))
	if code != 200 || strings.Contains(body, impToken) || strings.Contains(body, impKey) {
		t.Fatalf("import: %d %s", code, body)
	}
	if fi, _ := os.Stat(filepath.Join(supportDir, "profile.json")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("profile.json mode %v", fi.Mode())
	}
	checkState := func() {
		t.Helper()
		code, body := call(h, "GET", "/v1/state", "")
		if code != 200 || strings.Contains(body, impToken) || strings.Contains(body, impKey) || strings.Contains(body, "account_token") {
			t.Fatal("/v1/state returns a secret")
		}
		if !strings.Contains(body, `"has_account":true`) || !strings.Contains(body, `"account_id":"acct-1"`) {
			t.Fatalf("/v1/state does not show the account: %s", body)
		}
	}
	checkState()

	// exactly what the Swift app posts on "Save"
	gui := `{"name":"Home","server":"198.51.100.7:9443","key":"","block":"aes-128-gcm","exit":"gb2","local_port":32102}`
	if code, body := call(h, "POST", "/v1/profile", gui); code != 200 {
		t.Fatalf("save: %d %s", code, body)
	}
	p, err := loadProfile()
	if err != nil {
		t.Fatal(err)
	}
	if p.AccountID != "acct-1" || p.AccountToken != impToken || len(p.TLSPins) != 1 || p.Key != impKey || p.Mode != "fast2" || p.MTU != 1300 {
		t.Fatal("a GUI save removed imported fields")
	}
	if p.Exit != "gb2" || p.LocalPort != 32102 {
		t.Fatal("a GUI save was not applied")
	}
	checkState()

	// moving to another address keeps the pins, so the token stays protected
	call(h, "POST", "/v1/profile", strings.Replace(gui, "100.7", "100.8", 1))
	if p, _ = loadProfile(); p.Server != "198.51.100.8:9443" || len(p.TLSPins) != 1 || p.AccountToken != impToken {
		t.Fatal("address change lost the pins")
	}
	// a weaker cipher cannot be combined with an account
	if code, _ := call(h, "POST", "/v1/profile", strings.Replace(gui, "aes-128-gcm", "aes", 1)); code != 400 {
		t.Fatalf("downgrade accepted: %d", code)
	}
	// new server and new key: a different, manual profile
	manual := `{"name":"M","server":"203.0.113.5:9443","key":"Abcdefgh12345678","block":"aes-128-gcm","local_port":32101}`
	if code, body := call(h, "POST", "/v1/profile", manual); code != 200 {
		t.Fatalf("manual: %d %s", code, body)
	}
	if p, _ = loadProfile(); p.AccountID != "" || p.AccountToken != "" || len(p.TLSPins) != 0 {
		t.Fatal("account sent to an unrelated server")
	}
}

func TestImportRejects(t *testing.T) {
	setupFake(t)
	h := newSupervisor().handler()
	before, _ := loadProfile()
	for _, body := range []string{portable("node.example.com:443"), portable("[2001:db8::1]:443"), strings.Replace(portable("198.51.100.7:1"), impPin, "ab", 1), "{}"} {
		code, out := call(h, "POST", "/v1/import", body)
		if code != 400 || strings.Contains(out, impToken) || strings.Contains(out, impKey) {
			t.Fatalf("%d %s", code, out)
		}
	}
	if code, _ := call(h, "GET", "/v1/import", ""); code != 405 {
		t.Fatalf("GET: %d", code)
	}
	if after, _ := loadProfile(); after.Server != before.Server || after.Key != before.Key {
		t.Fatal("a rejected import changed the stored profile")
	}
}
