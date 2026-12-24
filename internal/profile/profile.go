// Package profile turns the portable client profile issued by the management
// platform (docs/production/NODE-API.md section 9) into a local client
// configuration. A profile is untrusted input and a credential: errors name the
// offending field and never repeat a value.
//
// The package has no cgo or pcap dependency, so the macOS helper can use it.
package profile

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	Format  = "paqet-profile"
	Version = 1

	maxSize = 64 << 10

	// KeepaliveTimeout is the smux keepalive timeout of imported profiles. The
	// former transport default of 8 s closed live sessions on slow lossy links,
	// where one lost segment stalls in-order delivery for longer than that (see
	// docs/production/CLIENT-COMPATIBILITY.md).
	KeepaliveTimeout = 30 * time.Second
)

// Profile mirrors the JSON document. ExpiresAt is informational: the server
// decides, and an account can be extended after the profile was issued.
type Profile struct {
	Format    string    `json:"format"`
	Version   int       `json:"version"`
	Name      string    `json:"name"`
	Server    Server    `json:"server"`
	Transport Transport `json:"transport"`
	Account   Account   `json:"account"`
	Exit      string    `json:"exit"`
	ExpiresAt *string   `json:"expires_at"`
}

type Server struct {
	Addr          string   `json:"addr"`
	TLSSPKISHA256 []string `json:"tls_spki_sha256"`
}

type Transport struct {
	Protocol string `json:"protocol"`
	Conn     int    `json:"conn"`
	Mode     string `json:"mode"`
	MTU      int    `json:"mtu"`
	Block    string `json:"block"`
	Key      string `json:"key"`
}

type Account struct {
	ID    string `json:"id"`
	Token string `json:"token"`
}

var (
	accountIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	exitTagRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)
	hostLabelRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	modes       = []string{"normal", "fast", "fast2", "fast3"}
)

// Parse reads exactly one profile document and validates it.
func Parse(r io.Reader) (*Profile, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if len(b) > maxSize {
		return nil, fmt.Errorf("profile: larger than %d bytes", maxSize)
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	var p Profile
	if err := dec.Decode(&p); err != nil {
		return nil, decodeError(err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("profile: unexpected data after the JSON document")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// decodeError drops everything encoding/json quotes from the input.
func decodeError(err error) error {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		return fmt.Errorf("profile: field %q has the wrong type", te.Field)
	}
	var se *json.SyntaxError
	if errors.As(err, &se) {
		return fmt.Errorf("profile: invalid JSON at byte %d", se.Offset)
	}
	if strings.Contains(err.Error(), "unknown field") {
		return errors.New("profile: contains a field this version does not know; upgrade paqet or request a new profile")
	}
	return errors.New("profile: incomplete or invalid JSON")
}

// secretText accepts what survives a round trip through a secret file: the
// configuration loader trims surrounding whitespace.
func secretText(s string, min, max int) bool {
	if len(s) < min || len(s) > max {
		return false
	}
	for i := range len(s) {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// Validate normalises p and reports every problem at once.
func (p *Profile) Validate() error {
	if p.Format != Format {
		return errors.New("profile: this is not a paqet profile (format)")
	}
	if p.Version != Version {
		return fmt.Errorf("profile: unsupported version %d (this client supports %d)", p.Version, Version)
	}
	var bad []string
	check := func(ok bool, msg string) {
		if !ok {
			bad = append(bad, msg)
		}
	}
	check(len(p.Name) <= 128 && !strings.ContainsFunc(p.Name, func(r rune) bool { return !unicode.IsPrint(r) }),
		"name must be at most 128 printable characters")
	if err := checkServer(p.Server.Addr); err != nil {
		bad = append(bad, "server.addr "+err.Error())
	}
	pins := p.Server.TLSSPKISHA256
	check(len(pins) == 1 || len(pins) == 2, "server.tls_spki_sha256 must have 1 or 2 entries")
	for i, pin := range pins {
		b, err := hex.DecodeString(pin)
		check(err == nil && len(b) == 32, fmt.Sprintf("server.tls_spki_sha256[%d] must be 64 hex characters", i))
		pins[i] = strings.ToLower(pin)
	}
	t := &p.Transport
	check(t.Protocol == "kcp", `transport.protocol must be "kcp"`)
	check(t.Conn >= 1 && t.Conn <= 256, "transport.conn must be 1-256")
	check(slices.Contains(modes, t.Mode), "transport.mode must be one of "+strings.Join(modes, ", "))
	check(t.MTU >= 576 && t.MTU <= 1500, "transport.mtu must be 576-1500")
	check(t.Block == "aes-128-gcm", `transport.block must be "aes-128-gcm"`)
	check(secretText(t.Key, 32, 256), "transport.key must be 32-256 printable characters without spaces")
	check(accountIDRe.MatchString(p.Account.ID), "account.id is invalid")
	check(secretText(p.Account.Token, 1, 255), "account.token must be 1-255 printable characters without spaces")
	check(p.Exit == "" || exitTagRe.MatchString(p.Exit), "exit is not a valid exit tag")
	if p.ExpiresAt != nil {
		_, err := time.Parse(time.RFC3339, *p.ExpiresAt)
		check(err == nil, "expires_at must be null or an RFC 3339 time")
	}
	if len(bad) > 0 {
		return fmt.Errorf("profile: %s", strings.Join(bad, "; "))
	}
	return nil
}

// Expired reports whether the issue-time expiry has passed.
func (p *Profile) Expired(now time.Time) bool {
	if p.ExpiresAt == nil {
		return false
	}
	t, err := time.Parse(time.RFC3339, *p.ExpiresAt)
	return err == nil && now.After(t)
}

func checkServer(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("must be host:port")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return errors.New("port must be 1-65535")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Zone() != "" || !ip.IsGlobalUnicast() {
			return errors.New("must be a unicast address")
		}
		return nil
	}
	if len(host) > 253 {
		return errors.New("host is invalid")
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	for _, l := range labels {
		if !hostLabelRe.MatchString(l) {
			return errors.New("host is invalid")
		}
	}
	// A numeric last label would be read as a malformed IPv4 address.
	if last := labels[len(labels)-1]; strings.Trim(last, "0123456789") == "" {
		return errors.New("host is invalid")
	}
	return nil
}
