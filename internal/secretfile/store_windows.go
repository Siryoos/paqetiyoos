package secretfile

import (
	"encoding/base64"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Default is the store used when the user does not choose one.
const Default = DPAPI

// entropy keeps other programs from opening the blob by accident. It is not a
// secret: any program of the same user could supply it.
var entropy = []byte("paqet client secret v1")

func blob(b []byte) *windows.DataBlob {
	return &windows.DataBlob{Size: uint32(len(b)), Data: unsafe.SliceData(b)}
}

func take(b *windows.DataBlob) []byte {
	out := append([]byte(nil), unsafe.Slice(b.Data, b.Size)...)
	_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(b.Data)))
	return out
}

func seal(store Store, _, secret string) (string, error) {
	if store != DPAPI {
		return "", ErrUnsupported
	}
	if secret == "" {
		return "", errors.New("empty secret")
	}
	var out windows.DataBlob
	if err := windows.CryptProtectData(blob([]byte(secret)), nil, blob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(take(&out)), nil
}

func open(store Store, ref string) (string, error) {
	if store != DPAPI {
		return "", ErrUnsupported
	}
	b, err := base64.StdEncoding.DecodeString(ref)
	if err != nil || len(b) == 0 {
		return "", errors.New("damaged")
	}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blob(b), nil, blob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", fmt.Errorf("only the user who imported the profile can open it: %w", err)
	}
	return string(take(&out)), nil
}

func forget(Store, string) error { return nil } // the blob is in the file

// Restrict limits dir and everything created in it to the current user, the
// administrators and the system, and stops inheriting other rights.
func Restrict(dir string) error {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + u.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
