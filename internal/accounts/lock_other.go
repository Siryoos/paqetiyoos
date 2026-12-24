//go:build !unix && !windows

package accounts

import (
	"errors"
	"os"
)

func lockExclusive(*os.File) error {
	return errors.New("accounts.state_dir is not supported on this operating system")
}
