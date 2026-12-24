package conf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// writeTestCert generates a throwaway key pair and returns its paths and pin.
func writeTestCert(t *testing.T, dir string) (certFile, keyFile, pin string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "node.crt"), filepath.Join(dir, "node.key")
	for f, b := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: der},
		keyFile:  {Type: "PRIVATE KEY", Bytes: kb},
	} {
		if err := os.WriteFile(f, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certFile, keyFile, SPKIHash(cert.RawSubjectPublicKeyInfo)
}

func TestTLSConfig(t *testing.T) {
	cert, key, pin := writeTestCert(t, t.TempDir())
	for _, tc := range []struct {
		name, role string
		tls        TLS
		ok         bool
	}{
		{"server", "server", TLS{CertFile: cert, KeyFile: key}, true},
		{"server without key", "server", TLS{CertFile: cert}, false},
		{"client", "client", TLS{ServerSPKISHA256: []string{pin}}, true},
		{"client rotation", "client", TLS{ServerSPKISHA256: []string{pin, pin}}, true},
		{"client without pin", "client", TLS{}, false},
		{"client three pins", "client", TLS{ServerSPKISHA256: []string{pin, pin, pin}}, false},
		{"client bad pin", "client", TLS{ServerSPKISHA256: []string{"abcd"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := tc.tls.Config(tc.role)
			if (err == nil) != tc.ok {
				t.Fatalf("err=%v want ok=%v", err, tc.ok)
			}
			if err == nil && cfg.MinVersion != tls.VersionTLS13 {
				t.Fatal("TLS 1.3 must be the minimum")
			}
		})
	}

	c := &Conf{Role: "client", Transport: Transport{KCP: &KCP{}, TLS: TLS{ServerSPKISHA256: []string{pin}}}}
	if c.validateTLS(); c.Transport.KCP.TLS != nil {
		t.Fatal("TLS must be off by default")
	}
	c.Transport.TLS.Enabled = true
	if errs := c.validateTLS(); len(errs) != 0 || c.Transport.KCP.TLS == nil {
		t.Fatalf("TLS not handed to the transport: %v", errs)
	}
}

func TestValidateNodeAPIAndStateDir(t *testing.T) {
	dir := t.TempDir()
	token, short := filepath.Join(dir, "token"), filepath.Join(dir, "short")
	if err := os.WriteFile(token, []byte(strings.Repeat("t", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(short, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	unixAbs := "unix:/run/paqet/node.sock"
	if runtime.GOOS == "windows" {
		unixAbs = `unix:C:\paqet\node.sock`
	}
	for _, tc := range []struct {
		name string
		api  NodeAPI
		want string // "" = valid
	}{
		{"off", NodeAPI{}, ""},
		{"loopback", NodeAPI{Listen: "127.0.0.1:9443", TokenFile: token}, ""},
		{"unix", NodeAPI{Listen: unixAbs}, ""},
		{"remote with TLS", NodeAPI{Listen: "192.0.2.1:9443", TokenFile: token, CertFile: "c", KeyFile: "k"}, ""},
		{"remote without TLS", NodeAPI{Listen: "192.0.2.1:9443", TokenFile: token}, "non-loopback"},
		{"wildcard without TLS", NodeAPI{Listen: ":9443", TokenFile: token}, "non-loopback"},
		{"TCP without token", NodeAPI{Listen: "127.0.0.1:9443"}, "token_file"},
		{"short token", NodeAPI{Listen: "127.0.0.1:9443", TokenFile: short}, "at least 32"},
		{"relative socket", NodeAPI{Listen: "unix:node.sock"}, "absolute"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Conf{Role: "server", NodeAPI: tc.api, Accounts: Accounts{Enabled: true, StateDir: dir}}
			got := strings.Join(errStrings(c.validateNodeAPI()), ";")
			if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
	c := &Conf{Role: "server", NodeAPI: NodeAPI{Listen: "unix:/x"}, Accounts: Accounts{Enabled: true}}
	if len(c.validateNodeAPI()) == 0 {
		t.Fatal("node_api without state_dir must be rejected")
	}

	both := &Conf{Role: "server", Accounts: Accounts{Enabled: true, StateDir: dir, List: []Account{{ID: "a", Token: "x"}}}}
	if got := strings.Join(errStrings(both.validateAccounts()), ";"); !strings.Contains(got, "mutually exclusive") {
		t.Fatalf("state_dir with list must be rejected, got %q", got)
	}
	only := &Conf{Role: "server", Accounts: Accounts{Enabled: true, Require: true, StateDir: dir}}
	if errs := only.validateAccounts(); len(errs) != 0 {
		t.Fatalf("state_dir alone must be valid: %v", errs)
	}
}

func TestKeepaliveTimeoutDefault(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		var def KCP
		if def.setDefaults(role); def.Smuxktimeout_ != 30 {
			t.Errorf("%s: default %d", role, def.Smuxktimeout_)
		}
		explicit := KCP{Smuxktimeout_: 8}
		if explicit.setDefaults(role); explicit.Smuxktimeout_ != 8 {
			t.Errorf("%s: explicit value replaced by %d", role, explicit.Smuxktimeout_)
		}
	}
}
