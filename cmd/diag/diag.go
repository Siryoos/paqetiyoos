// Package diag implements `paqet diag`: a report for support that contains no
// credential, account id or address.
package diag

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/spf13/cobra"

	"paqet/cmd/status"
	"paqet/cmd/version"
	"paqet/internal/client"
	"paqet/internal/conf"
	"paqet/internal/profile"
	"paqet/internal/secretfile"
)

// Cmd is the diag command.
var Cmd = newCmd()

type check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

type report struct {
	Version string         `json:"version"`
	Commit  string         `json:"commit"`
	System  string         `json:"system"`
	Time    string         `json:"time"`
	Checks  []check        `json:"checks"`
	Status  *client.Status `json:"status,omitempty"`
}

func newCmd() *cobra.Command {
	var path string
	c := &cobra.Command{
		Use:   "diag",
		Short: "Print a diagnostic report without secrets, account id or addresses",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(cmd.Context(), cmd.OutOrStdout(), path)
		},
	}
	c.Flags().StringVarP(&path, "config", "c", profile.ConfigFile, "configuration file of the client")
	return c
}

// raw is read without validation, so that a broken configuration can still be
// reported on.
type raw struct {
	Server  struct{ Addr string }
	Network struct {
		Interface  string
		GUID       string
		AutoDetect bool `yaml:"auto_detect"`
		IPv4, IPv6 struct {
			Addr      string
			RouterMAC string `yaml:"router_mac"`
		}
	}
	Account struct {
		ID, Token string
		TokenFile string `yaml:"token_file"`
	}
	Transport struct {
		TLS struct {
			Pins []string `yaml:"server_spki_sha256"`
		}
		KCP struct {
			Key     string
			KeyFile string `yaml:"key_file"`
		}
	}
}

// Run writes the report for the configuration at path.
func Run(ctx context.Context, w io.Writer, path string) error {
	r := report{Version: version.Version, Commit: version.GitCommit, System: runtime.GOOS + "/" + runtime.GOARCH, Time: time.Now().UTC().Format(time.RFC3339)}
	add := func(name string, err error, detail string) {
		if err != nil {
			detail = err.Error()
		}
		r.Checks = append(r.Checks, check{name, err == nil, detail})
	}

	var c raw
	b, err := os.ReadFile(path)
	if err == nil {
		if yaml.Unmarshal(b, &c) != nil {
			err = fmt.Errorf("not valid YAML") // the library's message quotes the file
		}
	}
	add("configuration_readable", err, "")
	hide := []string{c.Account.ID, c.Account.Token, c.Transport.KCP.Key, c.Server.Addr, c.Network.GUID,
		c.Network.IPv4.RouterMAC, c.Network.IPv6.RouterMAC, filepath.Dir(path)}
	hide = append(hide, c.Transport.TLS.Pins...)
	for _, a := range []string{c.Server.Addr, c.Network.IPv4.Addr, c.Network.IPv6.Addr} {
		if h, _, err := net.SplitHostPort(a); err == nil {
			hide = append(hide, h)
		}
	}
	if abs, err := filepath.Abs(path); err == nil {
		hide = append(hide, filepath.Dir(abs))
	}
	if h, err := os.UserHomeDir(); err == nil {
		hide = append(hide, h)
	}
	for _, f := range []struct{ name, path string }{{"key", c.Transport.KCP.KeyFile}, {"token", c.Account.TokenFile}} {
		if f.path == "" {
			continue
		}
		store, err := secretfile.StoreOf(f.path)
		if err == nil {
			var s string
			s, err = secretfile.Read(f.path)
			hide = append(hide, s)
		}
		add("secret_"+f.name, err, "store: "+string(store))
		hide = append(hide, filepath.Dir(f.path))
	}

	if err == nil {
		_, err := conf.LoadFromFile(path)
		add("configuration_valid", err, "")
	}
	add("packet_capture_library", PacketLibrary(), "")
	if h, _, err := net.SplitHostPort(c.Server.Addr); err == nil {
		d := profile.NewDetector()
		ip, err := d.ResolveServer(c.Server.Addr)
		add("server_name_resolves", err, "")
		if err == nil {
			hide = append(hide, ip.String(), h)
			u, err := d.Detect(ip, "")
			detail := ""
			if err == nil {
				hide = append(hide, u.Addr.String(), u.RouterMAC.String(), u.GUID)
				configured, _ := netip.ParseAddrPort(c.Network.IPv4.Addr)
				detail = fmt.Sprintf("follows network changes: %v; same as configured: %v", c.Network.AutoDetect,
					u.Interface == c.Network.Interface && u.Addr == configured.Addr())
			}
			add("network_detected", err, detail)
		}
	}
	if sock, err := status.SocketOf(path); err == nil {
		r.Status, err = status.Get(ctx, sock)
		add("client_running", err, "")
	}

	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, Redact(string(out), hide)+"\n")
	return err
}

var (
	ipRe  = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ip6Re = regexp.MustCompile(`(?i)\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){3,7}\b`)
	macRe = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b`)
	hexRe = regexp.MustCompile(`(?i)\b[0-9a-f]{64}\b`)
)

// Redact replaces the values in hide, as they are and as they appear inside a
// JSON string, and then everything that looks like an address or a key.
func Redact(s string, hide []string) string {
	var all []string
	for _, h := range hide {
		if len(h) < 3 || h == "/" {
			continue
		}
		q, _ := json.Marshal(h)
		all = append(all, h, strings.Trim(string(q), `"`))
	}
	slices.SortFunc(all, func(a, b string) int { return len(b) - len(a) }) // the longest first
	for _, h := range all {
		s = strings.ReplaceAll(s, h, "[redacted]")
	}
	for _, re := range []*regexp.Regexp{hexRe, macRe, ipRe} {
		s = re.ReplaceAllString(s, "[redacted]")
	}
	return ip6Re.ReplaceAllStringFunc(s, func(m string) string {
		if _, err := netip.ParseAddr(m); err != nil {
			return m // a time, for example
		}
		return "[redacted]"
	})
}
