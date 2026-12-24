package status

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"paqet/internal/client"
	"paqet/internal/conf"
	"paqet/internal/control"
)

func shortDir(t *testing.T) string { // t.TempDir can exceed the socket path limit on macOS
	d, err := os.MkdirTemp("", "pq")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestStatusAndStopOverTheSocket(t *testing.T) {
	dir := shortDir(t)
	sock, cfg := filepath.Join(dir, "c.sock"), filepath.Join(dir, "client.yaml")
	os.WriteFile(cfg, []byte("control:\n  socket: '"+sock+"'\n"), 0o600)
	run := func(stop bool) (string, error) {
		c := newCmd()
		if stop {
			c = newStopCmd()
		}
		var out bytes.Buffer
		c.SetOut(&out)
		c.SetErr(&out)
		c.SetArgs([]string{"-c", cfg})
		err := c.Execute()
		return out.String(), err
	}
	if _, err := run(false); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("without a client: %v", err)
	}
	cc := &conf.Conf{Account: conf.ClientAccount{ID: "acct-CANARY", Token: "tok-CANARY", ExpiresAt: "2031-01-02T03:04:05Z"}}
	cc.Transport.Conn = 1
	cl, err := client.New(cc)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := control.Start(ctx, cl, conf.Control{Socket: sock}, cancel); err != nil {
		t.Fatal(err)
	}
	if err := control.Start(ctx, cl, conf.Control{Socket: sock}, cancel); err == nil {
		t.Fatal("a second client took the socket over")
	}
	out, err := run(false)
	if err == nil || !strings.Contains(out, "connecting") || !strings.Contains(out, "according to the profile") {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(out, "CANARY") {
		t.Fatalf("credential shown:\n%s", out)
	}
	if out, err := run(true); err != nil || !strings.Contains(out, "stopped") {
		t.Fatalf("stop: %v\n%s", err, out)
	}
	if ctx.Err() == nil {
		t.Fatal("the client was not told to stop")
	}
}

func TestWrite(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	at, exp, left := now.Add(-time.Minute), now.Add(72*time.Hour), uint64(5_000_000)
	for name, tc := range map[string]struct {
		a       client.AccountStatus
		refused string
		want    []string
	}{
		"live":        {client.AccountStatus{Source: "server", Supported: true, Up: 1500, Down: 2_000_000, RemainingBytes: &left, ExpiresAt: &exp, AsOf: &at}, "", []string{"1.5 kB up, 2.0 MB down", "5.0 MB", "in 3 days"}},
		"unlimited":   {client.AccountStatus{Source: "server", Supported: true, AsOf: &at}, "", []string{"no limit", "never"}},
		"refused":     {client.AccountStatus{Source: "last_known", Supported: true, RemainingBytes: new(uint64), AsOf: &at}, "quota", []string{"allowance is used up", "last known, 1m0s old", "0 B"}},
		"old server":  {client.AccountStatus{Source: "none"}, "", []string{"not reported"}},
		"has expired": {client.AccountStatus{Source: "profile", Supported: true, ExpiresAt: &at}, "", []string{"(expired, according"}},
	} {
		var b bytes.Buffer
		Write(&b, &client.Status{State: "x", Account: &tc.a, AccountRefused: tc.refused}, now)
		for _, w := range tc.want {
			if !strings.Contains(b.String(), w) {
				t.Errorf("%s: %q is missing in\n%s", name, w, &b)
			}
		}
	}
}
