package conf

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
)

// TLS runs standard TLS 1.3 between KCP and smux. The KCP key is shared by all
// clients of a server, so it only gates packets; TLS is what keeps one
// customer's traffic and token confidential from another. Off by default, and
// the wire format without it is unchanged.
type TLS struct {
	Enabled  bool   `yaml:"enabled"`
	CertFile string `yaml:"cert_file"` // server
	KeyFile  string `yaml:"key_file"`  // server
	// ServerSPKISHA256 pins the server public key (client). Two entries allow
	// an overlap while the server key is rotated.
	ServerSPKISHA256 []string `yaml:"server_spki_sha256"`
}

// ErrPinMismatch is returned by Dial when the server presents another key than
// the pinned ones.
var ErrPinMismatch = errors.New("server public key does not match transport.tls.server_spki_sha256")

// SPKIHash returns the pin of a certificate: SHA-256 over its DER-encoded
// SubjectPublicKeyInfo.
func SPKIHash(rawSPKI []byte) string {
	sum := sha256.Sum256(rawSPKI)
	return hex.EncodeToString(sum[:])
}

// Config returns the crypto/tls configuration for role.
func (t *TLS) Config(role string) (*tls.Config, error) {
	if role == "server" {
		if t.CertFile == "" || t.KeyFile == "" {
			return nil, fmt.Errorf("transport.tls requires cert_file and key_file on the server")
		}
		cert, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("transport.tls certificate: %w", err)
		}
		return &tls.Config{
			MinVersion:             tls.VersionTLS13,
			Certificates:           []tls.Certificate{cert},
			SessionTicketsDisabled: true,
		}, nil
	}

	if n := len(t.ServerSPKISHA256); n < 1 || n > 2 {
		return nil, fmt.Errorf("transport.tls requires 1 or 2 server_spki_sha256 pins on the client")
	}
	pins := make([][]byte, 0, len(t.ServerSPKISHA256))
	for i, p := range t.ServerSPKISHA256 {
		b, err := hex.DecodeString(p)
		if err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("transport.tls.server_spki_sha256[%d] must be 64 hex characters", i)
		}
		pins = append(pins, b)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The pinned key replaces CA and host name validation. The handshake
		// still proves that the server holds the matching private key.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrPinMismatch
			}
			got := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			for _, p := range pins {
				if subtle.ConstantTimeCompare(got[:], p) == 1 {
					return nil
				}
			}
			return ErrPinMismatch
		},
	}, nil
}

// validateTLS builds the runtime TLS configuration and hands it to the KCP
// transport, which is what Dial and Listen receive.
func (c *Conf) validateTLS() []error {
	if !c.Transport.TLS.Enabled || c.Transport.KCP == nil {
		return nil
	}
	cfg, err := c.Transport.TLS.Config(c.Role)
	if err != nil {
		return []error{err}
	}
	c.Transport.KCP.TLS = cfg
	return nil
}
