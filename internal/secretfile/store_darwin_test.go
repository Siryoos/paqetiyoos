package secretfile

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// Uses a keychain of its own, so it needs no root and changes no real one.
func TestKeychain(t *testing.T) {
	kc := filepath.Join(t.TempDir(), "test.keychain")
	if out, err := exec.Command(securityTool, "create-keychain", "-p", "test", kc).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(securityTool, "delete-keychain", kc).Run() })
	ok, or := systemKeychain, needRoot
	systemKeychain, needRoot = kc, func() bool { return false }
	t.Cleanup(func() { systemKeychain, needRoot = ok, or })

	path := roundTrip(t, Keychain)
	if _, err := Seal(Keychain, path, "second"); err != nil {
		t.Fatalf("replacing: %v", err)
	}
	if got, _ := Read(path); got != "second" {
		t.Fatalf("not replaced: %q", got)
	}
	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := open(Keychain, path); err == nil {
		t.Fatal("the keychain item is still there")
	}
}

func TestKeychainNeedsRoot(t *testing.T) {
	or := needRoot
	needRoot = func() bool { return true }
	t.Cleanup(func() { needRoot = or })
	if _, err := Seal(Keychain, "/x", "y"); err == nil {
		t.Fatal("accepted without root")
	}
}
