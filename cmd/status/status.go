// Package status implements `paqet status` and `paqet stop`, which talk to a
// running client over its local control socket.
package status

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/spf13/cobra"

	"paqet/internal/client"
	"paqet/internal/profile"
)

// Cmd is the status command, StopCmd the stop command.
var (
	Cmd     = newCmd()
	StopCmd = newStopCmd()
)

// SocketOf reads only the socket path: showing the status needs no secrets, so
// a user who may not read them can still ask.
func SocketOf(confPath string) (string, error) {
	b, err := os.ReadFile(confPath)
	if err != nil {
		return "", err
	}
	var c struct {
		Control struct {
			Socket string `yaml:"socket"`
		} `yaml:"control"`
	}
	if err := yaml.Unmarshal(b, &c); err != nil {
		return "", fmt.Errorf("%s is not a valid configuration", confPath)
	}
	if c.Control.Socket == "" {
		return "", fmt.Errorf("%s has no control.socket: import the profile again with --force", confPath)
	}
	return c.Control.Socket, nil
}

func call(ctx context.Context, socket, method, path string, v any) error {
	cl := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
	req, err := http.NewRequestWithContext(ctx, method, "http://paqet"+path, nil)
	if err != nil {
		return err
	}
	r, err := cl.Do(req)
	if errors.Is(err, os.ErrPermission) {
		return errors.New("no access to the running client: use the account that started it")
	}
	if err != nil {
		return ErrNotRunning
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return fmt.Errorf("the client answered with status %d", r.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

// ErrNotRunning means that nothing answers on the control socket.
var ErrNotRunning = errors.New("the client is not running")

// Get returns the status of the client that listens on socket.
func Get(ctx context.Context, socket string) (*client.Status, error) {
	var s client.Status
	if err := call(ctx, socket, http.MethodGet, "/v1/status", &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func defaultConfig() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "paqet", profile.ConfigFile)
	}
	return profile.ConfigFile
}

func newCmd() *cobra.Command {
	var conf string
	var asJSON bool
	c := &cobra.Command{
		Use:   "status",
		Short: "Show connection, usage, remaining quota and expiry of the running client",
		Long: `Asks the running client. The exit status is 0 if it is connected and 1 if it is
not running or not connected.`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sock, err := SocketOf(conf)
			if err != nil {
				return err
			}
			s, err := Get(cmd.Context(), sock)
			if err != nil {
				return err
			}
			if asJSON {
				e := json.NewEncoder(cmd.OutOrStdout())
				e.SetIndent("", "  ")
				err = e.Encode(s)
			} else {
				Write(cmd.OutOrStdout(), s, time.Now())
			}
			if err == nil && s.State != "connected" {
				err = errors.New("not connected")
			}
			return err
		},
	}
	c.Flags().StringVarP(&conf, "config", "c", defaultConfig(), "configuration file of the client")
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}

func newStopCmd() *cobra.Command {
	var conf string
	c := &cobra.Command{
		Use:           "stop",
		Short:         "Stop the running client and sign it off at the server",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sock, err := SocketOf(conf)
			if err != nil {
				return err
			}
			var r struct{}
			if err := call(cmd.Context(), sock, http.MethodPost, "/v1/stop", &r); err != nil {
				return err
			}
			for range 50 {
				if _, err := Get(cmd.Context(), sock); errors.Is(err, ErrNotRunning) {
					fmt.Fprintln(cmd.OutOrStdout(), "stopped")
					return nil
				}
				time.Sleep(100 * time.Millisecond)
			}
			return errors.New("the client is still running")
		},
	}
	c.Flags().StringVarP(&conf, "config", "c", defaultConfig(), "configuration file of the client")
	return c
}

var refusals = map[string]string{
	"unauthorized": "the server does not accept the account: ask for a new profile",
	"disabled":     "the account is disabled",
	"expired":      "the account has expired",
	"quota":        "the traffic allowance is used up",
	"server_key":   "the server key is not the expected one: nothing was sent, ask for a new profile",
}

// Write prints s for a person.
func Write(w io.Writer, s *client.Status, now time.Time) {
	line := func(k, format string, a ...any) { fmt.Fprintf(w, "%-11s"+format+"\n", append([]any{k + ":"}, a...)...) }
	line("state", "%s", s.State)
	if s.AccountRefused != "" {
		line("reason", "%s", refusals[s.AccountRefused])
	}
	for _, x := range s.Sessions {
		line("session", "%s, %.0f ms, %d open streams, %d reconnects", x.State, x.RTTms, x.Streams, x.Recov)
	}
	a := s.Account
	if a == nil {
		return
	}
	if a.AsOf != nil {
		note := ""
		if a.Source == "last_known" {
			note = " (last known, " + now.Sub(*a.AsOf).Round(time.Second).String() + " old)"
		}
		line("traffic", "%s up, %s down in total on this server%s", size(a.Up), size(a.Down), note)
		if a.RemainingBytes != nil {
			line("remaining", "%s", size(*a.RemainingBytes))
		} else {
			line("remaining", "no limit")
		}
	} else if !a.Supported {
		line("traffic", "not reported by this server")
	}
	switch {
	case a.ExpiresAt == nil && a.AsOf != nil:
		line("expires", "never")
	case a.ExpiresAt != nil:
		left := "expired"
		if d := a.ExpiresAt.Sub(now); d >= 48*time.Hour {
			left = fmt.Sprintf("in %d days", int(d.Hours()/24))
		} else if d > 0 {
			left = "in " + d.Round(time.Minute).String()
		}
		if a.Source == "profile" {
			left += ", according to the profile"
		}
		line("expires", "%s (%s)", a.ExpiresAt.Local().Format("2006-01-02 15:04"), left)
	}
}

func size(n uint64) string {
	f, u := float64(n), 0
	for f >= 1000 && u < 4 {
		f, u = f/1000, u+1
	}
	if u == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f %s", f, []string{"", "kB", "MB", "GB", "TB"}[u])
}
