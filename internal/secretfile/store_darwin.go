package secretfile

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Default stays the 0600 file: the keychain has to be chosen, because only root
// can read the system keychain and an import may run as an ordinary user.
const Default = File

const (
	securityTool = "/usr/bin/security"
	service      = "paqet"
)

// systemKeychain is the one that a process without a login session can open.
var systemKeychain = "/Library/Keychains/System.keychain"

var needRoot = func() bool { return os.Geteuid() != 0 }

func security(stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, securityTool, args...)
	c.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	c.Stdout = &out // stderr is dropped: it could repeat the input
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("security %s: %w", args[0], err)
	}
	return strings.TrimSpace(out.String()), nil
}

// seal stores the secret under the path of its file. It reaches the tool on
// standard input, never as an argument that other users could see, and as
// base64, so that nothing in it is read as syntax.
func seal(store Store, path, secret string) (string, error) {
	if store != Keychain {
		return "", ErrUnsupported
	}
	if needRoot() {
		return "", errors.New("the system keychain needs root: run the import with sudo")
	}
	if strings.ContainsAny(path, "\"\\\r\n") {
		return "", errors.New("the directory name has characters that cannot be stored")
	}
	cmd := fmt.Sprintf("add-generic-password -U -s %s -a \"%s\" -w %s \"%s\"\n",
		service, path, base64.StdEncoding.EncodeToString([]byte(secret)), systemKeychain)
	_, err := security(cmd, "-i")
	return path, err
}

func open(store Store, ref string) (string, error) {
	if store != Keychain {
		return "", ErrUnsupported
	}
	s, err := security("", "find-generic-password", "-s", service, "-a", ref, "-w", systemKeychain)
	if err != nil {
		return "", err
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", errors.New("damaged")
	}
	return string(b), nil
}

func forget(store Store, ref string) error {
	if store != Keychain {
		return ErrUnsupported
	}
	_, err := security("", "delete-generic-password", "-s", service, "-a", ref, systemKeychain)
	return err
}

// Restrict is not needed: the import checks the directory mode.
func Restrict(string) error { return nil }
