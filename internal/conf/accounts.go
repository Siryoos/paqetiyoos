package conf

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"paqet/internal/secretfile"
)

// ValidAccountID reports whether id has the account id syntax.
func ValidAccountID(id string) bool { return accountIDRe.MatchString(id) }

// ValidExitTag reports whether tag has the exit tag syntax.
func ValidExitTag(tag string) bool { return tagRe.MatchString(tag) }

var accountIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Account is one server-side tenant identity. Limits are enforced per account,
// independently of the global egress.max_streams cap. Zero limits mean
// unlimited; expires_at and disabled provide lifecycle suspension.
type Account struct {
	ID            string   `yaml:"id"`
	Token         string   `yaml:"token"` // optional inline secret (discouraged; use token_sha256/token_file)
	TokenFile     string   `yaml:"token_file"`
	TokenSHA256   string   `yaml:"token_sha256"`
	Disabled      bool     `yaml:"disabled"`
	ExpiresAt     string   `yaml:"expires_at"` // RFC3339, optional
	MaxStreams    int      `yaml:"max_streams"`
	MaxSessions   int      `yaml:"max_sessions"`
	BandwidthKbps int      `yaml:"bandwidth_kbps"`
	AllowedExits  []string `yaml:"allowed_exits"`

	Expiry  time.Time           `yaml:"-"`
	Hash    [32]byte            `yaml:"-"`
	HashSet bool                `yaml:"-"`
	Allowed map[string]struct{} `yaml:"-"`
}

// Accounts enables per-account authentication and isolation. When Enabled is
// false the server keeps legacy v1.x behaviour and never requires PAUTH.
// Require rejects unauthenticated proxy streams even if an account is absent;
// it is only meaningful with Enabled=true.
type Accounts struct {
	Enabled bool      `yaml:"enabled"`
	Require bool      `yaml:"require"`
	List    []Account `yaml:"list"`
	// StateDir enables runtime accounts: they are managed through node_api and
	// kept, with their usage counters, in this directory. Excludes List.
	StateDir string `yaml:"state_dir"`
}

// ClientAccount configures a client's PAUTH identity. Token may be supplied
// inline or through a file (recommended; mounted from a Kubernetes Secret).
type ClientAccount struct {
	ID        string `yaml:"id"`
	Token     string `yaml:"token"`
	TokenFile string `yaml:"token_file"`
	// ExpiresAt is what the profile said when it was issued (RFC 3339). It is
	// only shown to the user; the server decides.
	ExpiresAt string `yaml:"expires_at"`
}

func (c *Conf) validateAccounts() []error {
	var errs []error
	a := &c.Accounts
	if a.Require && !a.Enabled {
		errs = append(errs, fmt.Errorf("accounts.require requires accounts.enabled"))
	}
	if a.StateDir != "" {
		if !a.Enabled {
			errs = append(errs, fmt.Errorf("accounts.state_dir requires accounts.enabled"))
		}
		if len(a.List) > 0 {
			errs = append(errs, fmt.Errorf("accounts.state_dir and accounts.list are mutually exclusive"))
		}
	}
	seen := map[string]bool{}
	for i := range a.List {
		ac := &a.List[i]
		if !accountIDRe.MatchString(ac.ID) {
			errs = append(errs, fmt.Errorf("accounts.list[%d] invalid id", i))
		}
		if seen[ac.ID] {
			errs = append(errs, fmt.Errorf("accounts.list[%d] duplicate id %q", i, ac.ID))
		}
		seen[ac.ID] = true
		if ac.MaxStreams < 0 {
			errs = append(errs, fmt.Errorf("accounts.list[%d] max_streams must be >= 0", i))
		}
		if ac.MaxSessions < 0 {
			errs = append(errs, fmt.Errorf("accounts.list[%d] max_sessions must be >= 0", i))
		}
		if ac.BandwidthKbps < 0 {
			errs = append(errs, fmt.Errorf("accounts.list[%d] bandwidth_kbps must be >= 0", i))
		}
		if ac.ExpiresAt != "" {
			t, err := time.Parse(time.RFC3339, ac.ExpiresAt)
			if err != nil {
				errs = append(errs, fmt.Errorf("accounts.list[%d] invalid expires_at (want RFC3339)", i))
			} else {
				ac.Expiry = t
			}
		}
		sources := 0
		if ac.Token != "" {
			sources++
		}
		if ac.TokenFile != "" {
			sources++
		}
		if ac.TokenSHA256 != "" {
			sources++
		}
		if sources > 1 {
			errs = append(errs, fmt.Errorf("accounts.list[%d] set only one of token, token_file, token_sha256", i))
		}
		if ac.TokenSHA256 != "" {
			b, err := hex.DecodeString(ac.TokenSHA256)
			if err != nil || len(b) != 32 {
				errs = append(errs, fmt.Errorf("accounts.list[%d] token_sha256 must be 64 hex characters", i))
			} else {
				copy(ac.Hash[:], b)
				ac.HashSet = true
			}
		} else if ac.Token != "" || ac.TokenFile != "" {
			tok := ac.Token
			if ac.TokenFile != "" {
				b, err := os.ReadFile(ac.TokenFile)
				if err != nil {
					errs = append(errs, fmt.Errorf("accounts.list[%d] token_file unreadable: %v", i, err))
				} else {
					tok = strings.TrimSpace(string(b))
				}
			}
			if tok == "" && ac.TokenFile == "" {
				errs = append(errs, fmt.Errorf("accounts.list[%d] token is required", i))
			} else if tok != "" {
				ac.Hash = sha256.Sum256([]byte(tok))
				ac.HashSet = true
			}
			// Wipe inline token after hashing so it is never retained or logged.
			ac.Token = ""
		} else {
			errs = append(errs, fmt.Errorf("accounts.list[%d] one of token, token_file, token_sha256 is required", i))
		}
		if len(ac.AllowedExits) > 0 {
			ac.Allowed = map[string]struct{}{}
			for _, t := range ac.AllowedExits {
				if !tagRe.MatchString(t) {
					errs = append(errs, fmt.Errorf("accounts.list[%d] invalid allowed_exits tag %q", i, t))
				}
				ac.Allowed[t] = struct{}{}
			}
		}
	}
	if c.Role == "client" {
		ca := &c.Account
		hasID := ca.ID != ""
		hasTok := ca.Token != "" || ca.TokenFile != ""
		if hasID != hasTok {
			errs = append(errs, fmt.Errorf("account requires both id and token/token_file"))
		}
		if !accountIDRe.MatchString(ca.ID) && ca.ID != "" {
			errs = append(errs, fmt.Errorf("account.id is invalid"))
		}
		if ca.Token != "" && ca.TokenFile != "" {
			errs = append(errs, fmt.Errorf("account: set only one of token or token_file"))
		}
		if ca.TokenFile != "" {
			tok, err := secretfile.Read(ca.TokenFile)
			if err != nil {
				errs = append(errs, fmt.Errorf("account.token_file unreadable: %v", err))
			} else {
				ca.Token = tok
			}
		}
		if len(ca.Token) > 255 {
			errs = append(errs, fmt.Errorf("account token exceeds 255 bytes"))
		}
	}
	return errs
}
