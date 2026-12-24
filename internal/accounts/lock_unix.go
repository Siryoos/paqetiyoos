//go:build unix

package accounts

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lockExclusive takes an exclusive lock that ends with the process.
func lockExclusive(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return fmt.Errorf("in use by another process: %w", err)
	}
	return err
}
