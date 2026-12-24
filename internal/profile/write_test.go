package profile

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-yaml"

	"paqet/internal/conf"
	"paqet/internal/secretfile"
)

func testUplink() Uplink {
	return Uplink{Interface: "eth0", Addr: netip.MustParseAddr("192.0.2.10"), RouterMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
}

func loopback(t *testing.T) string {
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			return i.Name
		}
	}
	t.Skip("no loopback interface")
	return ""
}

// The generated file must mean the same to the real loader: a field that it
// ignored (transport.tls above all) would be a silent downgrade.
func TestInstalledConfigLoadsStrictWithTLS(t *testing.T) {
	p := mustParse(t, doc(nil))
	u := testUplink()
	u.Interface = loopback(t)
	if runtime.GOOS == "windows" {
		u.GUID = `\Device\NPF_{01234567-89AB-CDEF-0123-456789ABCDEF}`
	}
	dirName := "a quoted: #dir"
	if runtime.GOOS == "windows" {
		dirName = "a quoted #dir" // a colon is not allowed in a Windows path
	}
	// A short system temp dir: the control socket path must fit in maxSocketPath,
	// which a Windows t.TempDir() path with the test name in it does not.
	tmp, err := os.MkdirTemp("", "paqet-install-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	path, err := Install(p, u, filepath.Join(tmp, dirName), Options{AutoDetect: true})
	if err != nil {
		t.Fatal(err)
	}
	c, err := conf.LoadFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	k := c.Transport.KCP
	if !c.Security.Strict || !c.Transport.TLS.Enabled || k.TLS == nil || len(c.Transport.TLS.ServerSPKISHA256) != 1 ||
		c.Transport.TLS.ServerSPKISHA256[0] != strings.ToLower(testPin) {
		t.Fatal("TLS or strict mode is not active in the loaded configuration")
	}
	if k.Key != testKey || c.Account.Token != testToken || c.Account.ID != "acct-1" {
		t.Fatal("credentials did not survive")
	}
	if k.Block_ != "aes-128-gcm" || k.Block == nil || k.MTU != 1350 || k.Mode != "fast" || k.Smuxktimeout != KeepaliveTimeout ||
		!c.Transport.ConnectAck || c.Exit != "direct" || c.Server.Addr.String() != "198.51.100.7:9443" {
		t.Fatalf("settings did not survive")
	}
	if !c.Network.AutoDetect || filepath.Base(c.Control.Socket) != "control.sock" {
		t.Fatal("network detection or the status socket is off")
	}
	if len(c.SOCKS5) != 1 || !c.SOCKS5[0].Listen.IP.IsLoopback() {
		t.Fatal("SOCKS5 must listen on loopback only")
	}
}

func TestInstallPermissionsAndOverwrite(t *testing.T) {
	p := mustParse(t, doc(nil))
	dir := filepath.Join(t.TempDir(), "x", "paqet")
	path, err := Install(p, testUplink(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		if fi, _ := os.Stat(dir); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
			t.Fatalf("directory mode %v", fi.Mode())
		}
		es, _ := os.ReadDir(dir)
		if len(es) != 3 {
			t.Fatalf("unexpected files: %v", es)
		}
		for _, e := range es {
			if fi, _ := e.Info(); runtime.GOOS != "windows" && fi.Mode() != 0o600 {
				t.Fatalf("%s mode %v", e.Name(), fi.Mode())
			}
		}
	}
	check()
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), testKey) || strings.Contains(string(b), testToken) {
		t.Fatal("secret in client.yaml")
	}

	q := mustParse(t, doc(set("account.token", "new-token")))
	if _, err := Install(q, testUplink(), dir, Options{}); err == nil {
		t.Fatal("overwrote without force")
	}
	tok := filepath.Join(dir, tokenFile)
	if got, _ := secretfile.Read(tok); got != testToken {
		t.Fatal("refused import changed a file")
	}
	os.Chmod(tok, 0o644) // a loose mode must not survive --force
	if _, err := Install(q, testUplink(), dir, Options{Force: true}); err != nil {
		t.Fatal(err)
	}
	if got, _ := secretfile.Read(tok); got != "new-token" {
		t.Fatal("force did not replace the token")
	}
	check()
}

func TestInstallRefusesSharedDirectoryAndSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes and unprivileged symlinks do not exist on Windows")
	}
	p := mustParse(t, doc(nil))
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	if _, err := Install(p, testUplink(), dir, Options{}); err == nil || !strings.Contains(err.Error(), "chmod 700") {
		t.Fatalf("err=%v", err)
	}
	os.Chmod(dir, 0o700)
	os.Symlink("/dev/null", filepath.Join(dir, keyFile))
	if _, err := Install(p, testUplink(), dir, Options{Force: true}); err == nil {
		t.Fatal("wrote over a symlink")
	}
}

// Hostile text must stay one scalar.
func TestRenderEscapes(t *testing.T) {
	for _, s := range []string{"yes", "null", "0x10", "1e3", "~", "- a", "a: b", "a #b", `"`, `'`, `\n`, "a\nrole: server", "&x", "*x", "{a: b}", "!!int 1", "%", "@", "`", " lead", "é"} {
		p := mustParse(t, doc(nil))
		u := testUplink()
		u.Interface = s
		b, err := render(p, u, "/etc/"+s, true)
		if err != nil {
			t.Logf("%q refused: %v", s, err) // refusing is safe
			continue
		}
		var m struct {
			Role    string
			Network struct{ Interface string }
			Account struct {
				TokenFile string `yaml:"token_file"`
			}
		}
		if err := yaml.Unmarshal(b, &m); err != nil {
			t.Fatalf("%q: %v\n%s", s, err, b)
		}
		if m.Role != "client" || m.Network.Interface != s || m.Account.TokenFile != filepath.Join("/etc/"+s, tokenFile) {
			t.Fatalf("%q changed the document:\n%s", s, b)
		}
	}
}

func TestRenderIPv6(t *testing.T) {
	u := testUplink()
	u.Addr = netip.MustParseAddr("2001:db8::10")
	b, err := render(mustParse(t, doc(set("server.addr", "[2001:db8::1]:443"))), u, "/x", true)
	if err != nil || !strings.Contains(string(b), "ipv6:") || strings.Contains(string(b), "ipv4:") {
		t.Fatalf("%v\n%s", err, b)
	}
	if KeepaliveTimeout%time.Second != 0 {
		t.Fatal("keepalive timeout must be whole seconds")
	}
}

func TestRemoveLeavesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "paqet")
	if _, err := Install(mustParse(t, doc(nil)), testUplink(), dir, Options{}); err != nil {
		t.Fatal(err)
	}
	if err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("directory still there: %v", err)
	}
	if err := Remove(dir); err != nil {
		t.Fatalf("removing twice: %v", err)
	}
}
