package secretfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const secret = `s3cret "quoted" \back$slash'`

func roundTrip(t *testing.T, store Store) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a dir.key")
	b, err := Seal(store, path, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(path); err != nil || got != secret {
		t.Fatalf("read back %q, %v", got, err)
	}
	if s, err := StoreOf(path); err != nil || s != store {
		t.Fatalf("store %q, %v", s, err)
	}
	if store != File && strings.Contains(string(b), "s3cret") {
		t.Fatal("the file contains the plain secret")
	}
	return path
}

func TestPlainFile(t *testing.T) {
	path := roundTrip(t, File)
	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("file still there")
	}
	if err := Remove(path); err != nil {
		t.Fatalf("removing twice: %v", err)
	}
}

func TestDefaultStoreRoundTrips(t *testing.T) { roundTrip(t, Default) }

func TestReservedPrefixIsRefused(t *testing.T) {
	if _, err := Seal(File, "x", prefix+"dpapi:AAAA"); err == nil {
		t.Fatal("a plain secret that reads as a reference was accepted")
	}
}

// A reference that cannot be opened must be an error, never used as the secret.
func TestUnusableReferenceFails(t *testing.T) {
	for _, s := range []string{"dpapi:AAAA", "dpapi:", "keychain:/does/not/exist", "other:x"} {
		path := filepath.Join(t.TempDir(), "k")
		os.WriteFile(path, []byte(prefix+s+"\n"), 0o600)
		if got, err := Read(path); err == nil || got != "" {
			t.Errorf("%s: %q, %v", s, got, err)
		}
	}
}
