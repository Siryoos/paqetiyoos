package secretfile

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestTamperedBlobIsRefused(t *testing.T) {
	path := roundTrip(t, DPAPI)
	b, _ := os.ReadFile(path)
	_, ref := parse(string(b))
	raw, _ := base64.StdEncoding.DecodeString(ref)
	raw[len(raw)-1] ^= 1
	os.WriteFile(path, []byte(prefix+"dpapi:"+base64.StdEncoding.EncodeToString(raw)), 0o600)
	if s, err := Read(path); err == nil || s != "" {
		t.Fatalf("tampered blob opened: %v", err)
	}
}

func TestRestrict(t *testing.T) {
	dir := t.TempDir()
	if err := Restrict(dir); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "x")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, f} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		s := sd.String()
		if n := strings.Count(s, "(A;"); n != 3 {
			t.Errorf("%s: %d entries, want 3: %s", p, n, s)
		}
		for _, wide := range []string{";;;WD)", ";;;BU)", ";;;AU)"} { // everyone, users, authenticated users
			if strings.Contains(s, wide) {
				t.Errorf("%s: open to other users: %s", p, s)
			}
		}
	}
}
