// Package secretfile reads and writes the client's secret files. A secret file
// holds either the plain secret (mode 0600) or a reference that only the
// operating system can open: a DPAPI blob on Windows, a keychain item on macOS.
// The configuration names a file in every case, so the loader needs no option.
package secretfile

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// Store is where a secret is kept.
type Store string

const (
	File     Store = "file"     // plain text, protected by the file mode
	DPAPI    Store = "dpapi"    // Windows: encrypted for the current user
	Keychain Store = "keychain" // macOS: system keychain, readable by root
)

const prefix = "paqet-secret:v1:"

// ErrUnsupported is returned for a store of another operating system.
var ErrUnsupported = errors.New("this secret store is not available on this operating system")

// Read returns the secret that path holds or refers to.
func Read(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	store, ref := parse(string(b))
	if store == File {
		return ref, nil
	}
	s, err := open(store, ref)
	if err != nil {
		return "", fmt.Errorf("%s: cannot open the %s secret: %w", path, store, err)
	}
	return s, nil
}

// StoreOf reports how the secret in path is kept.
func StoreOf(path string) (Store, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s, _ := parse(string(b))
	return s, nil
}

func parse(s string) (Store, string) {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(s, prefix); ok {
		if store, ref, ok := strings.Cut(rest, ":"); ok {
			return Store(store), ref
		}
	}
	return File, s
}

// Seal puts secret into store and returns the content for the secret file at
// path. The result is checked by opening it again before it is returned.
func Seal(store Store, path, secret string) ([]byte, error) {
	if store == File {
		if strings.HasPrefix(secret, prefix) {
			return nil, errors.New("the secret has a reserved prefix")
		}
		return []byte(secret + "\n"), nil
	}
	ref, err := seal(store, path, secret)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", store, err)
	}
	if got, err := open(store, ref); err != nil || got != secret {
		return nil, fmt.Errorf("%s: the stored secret cannot be read back", store)
	}
	return []byte(prefix + string(store) + ":" + ref + "\n"), nil
}

// Remove deletes the secret file and what it refers to.
func Remove(path string) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if store, ref := parse(string(b)); store != File {
		if err := forget(store, ref); err != nil {
			return fmt.Errorf("%s: cannot delete the %s secret: %w", path, store, err)
		}
	}
	return os.Remove(path)
}
