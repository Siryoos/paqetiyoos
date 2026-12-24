package importer

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"paqet/internal/profile"
)

const (
	key   = "0123456789abcdef0123456789abcdef-KEY"
	token = "tok-SECRET-value"
)

var doc = `{"format":"paqet-profile","version":1,"name":"n",
"server":{"addr":"198.51.100.7:9443","tls_spki_sha256":["` + strings.Repeat("ab", 32) + `"]},
"transport":{"protocol":"kcp","conn":1,"mode":"fast","mtu":1350,"block":"aes-128-gcm","key":"` + key + `"},
"account":{"id":"acct-1","token":"` + token + `"},"exit":"direct","expires_at":"2020-01-01T00:00:00Z"}`

func exec(goos, stdin string, args ...string) (string, error) {
	d := profile.NewDetector()
	d.GOOS = goos
	d.Native = func(netip.Addr, string) (profile.Uplink, error) {
		return profile.Uplink{}, errors.New("no adapter")
	}
	c := newCmd(goos, d)
	var out bytes.Buffer
	c.SetIn(strings.NewReader(stdin))
	c.SetOut(&out)
	c.SetErr(&out)
	c.SetArgs(args)
	err := c.Execute()
	return out.String(), err
}

func TestImport(t *testing.T) {
	manual := []string{"--interface", "eth0", "--address", "192.0.2.10", "--gateway-mac", "02:00:00:00:00:01"}
	file := filepath.Join(t.TempDir(), "p.json")
	if err := os.WriteFile(file, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"-", file} {
		dir := filepath.Join(t.TempDir(), "paqet")
		args := append([]string{src, "--dir", dir}, manual...)
		out, err := exec("linux", doc, args...)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, key) || strings.Contains(out, token) {
			t.Fatalf("secret printed:\n%s", out)
		}
		if !strings.Contains(out, "expired") {
			t.Error("no expiry warning")
		}
		if _, err := os.Stat(filepath.Join(dir, profile.ConfigFile)); err != nil {
			t.Fatal(err)
		}
		if _, err := exec("linux", doc, args...); err == nil || !strings.Contains(err.Error(), "--force") {
			t.Fatalf("second import: %v", err)
		}
		if _, err := exec("linux", doc, append(args, "--force")...); err != nil {
			t.Fatal(err)
		}
	}
}

func TestImportWindowsAsksForValuesIfDetectionFails(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "paqet")
	_, err := exec("windows", doc, "-", "--dir", dir)
	if err == nil {
		t.Fatal("no error")
	}
	for _, w := range []string{"--interface", "--address", "--gateway-mac", "--guid"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("message lacks %s", w)
		}
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("directory created by a failed import")
	}
}

func TestImportPartialValues(t *testing.T) {
	if _, err := exec("linux", doc, "-", "--dir", t.TempDir(), "--address", "192.0.2.10"); err == nil {
		t.Fatal("partial manual values accepted")
	}
}

func TestForgetNeedsADirectory(t *testing.T) {
	c := newForgetCmd()
	c.SetArgs(nil)
	c.SetOut(&bytes.Buffer{})
	c.SetErr(&bytes.Buffer{})
	if err := c.Execute(); err == nil {
		t.Fatal("ran without --dir")
	}
}
