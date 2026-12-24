//go:build !windows && !darwin

package secretfile

// Default is the store used when the user does not choose one.
const Default = File

func seal(Store, string, string) (string, error) { return "", ErrUnsupported }
func open(Store, string) (string, error)         { return "", ErrUnsupported }
func forget(Store, string) error                 { return ErrUnsupported }

// Restrict is not needed: the import checks the directory mode.
func Restrict(string) error { return nil }
