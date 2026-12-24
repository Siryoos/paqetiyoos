package main

import (
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/goccy/go-yaml"
)

// The test binary doubles as the fake engine / routing engine.
func TestMain(m *testing.M) {
	switch os.Getenv("FAKE_PROC") {
	case "engine":
		fakeEngine()
		return
	case "singbox":
		if len(os.Args) > 1 && os.Args[1] == "check" {
			return
		}
		select {}
	}
	os.Exit(m.Run())
}

func fakeEngine() {
	cfg, _ := os.ReadFile(os.Args[len(os.Args)-1])
	var c struct {
		Control struct{ Socket string }
	}
	if yaml.Unmarshal(cfg, &c) != nil {
		os.Exit(1)
	}
	sock := c.Control.Socket
	os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		os.Exit(1)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		if _, err := os.Stat(sock + ".refused"); err == nil {
			w.Write([]byte(`{"sessions":[{"state":"refused"}],"account_refused":"quota"}`))
			return
		}
		w.Write([]byte(`{"sessions":[{"state":"healthy","rtt_ms":5}]}`))
	})
	mux.HandleFunc("/v1/exits", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"exits":[]}`)) })
	http.Serve(ln, mux)
}

type fakeEnv struct {
	mu      sync.Mutex
	anchor  bool
	tokens  map[string]bool
	nextTok int
	loads   int
	clears  int
}

func writeWrapper(t *testing.T, path, kind string) {
	script := fmt.Sprintf("#!/bin/sh\nFAKE_PROC=%s exec %s \"$@\"\n", kind, os.Args[0])
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func setupFake(t *testing.T) *fakeEnv {
	root, err := os.MkdirTemp("/tmp", "pq") // t.TempDir is too long for a socket path on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	supportDir, logDir, runDir = root+"/support", root+"/logs", root+"/run"
	binDir, engineSock, stateFile = root+"/bin", root+"/run/engine.sock", root+"/state.json"
	os.MkdirAll(binDir, 0o755)
	os.MkdirAll(supportDir, 0o700)
	writeWrapper(t, binDir+"/paqetiyoos", "engine")
	writeWrapper(t, binDir+"/sing-box", "singbox")
	writeJSON("profile.json", Profile{Server: "198.51.100.7:9443", Key: "Abcdefgh12345678", Block: "aes-128-gcm", LocalPort: 32101})
	st := defaultSettings()
	st.KillSwitch = false
	writeJSON("settings.json", st)

	env := &fakeEnv{tokens: map[string]bool{}}
	realRun := run
	run = func(name string, args ...string) (string, error) {
		a := strings.Join(args, " ")
		switch {
		case strings.HasSuffix(name, "netstat"):
			return "default 192.168.1.1 UGScg en0\n", nil
		case strings.HasSuffix(name, "ifconfig") && a == "-l":
			return "lo0 en0", nil
		case strings.HasSuffix(name, "ifconfig") && a == tunName:
			return "flags=UP\n\tinet 172.19.0.1 netmask 0xfffffffc", nil
		case strings.HasSuffix(name, "ifconfig"):
			return "\tinet 192.168.1.5 netmask 0xffffff00", nil
		case strings.HasSuffix(name, "arp"):
			return "? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0", nil
		case strings.HasSuffix(name, "ping"):
			return "", nil
		case strings.HasSuffix(name, "route"):
			return "interface: en0\n", nil
		case strings.HasSuffix(name, "scutil"):
			return "nameserver[0] : 192.168.1.1", nil
		case strings.HasSuffix(name, "pfctl"):
			env.mu.Lock()
			defer env.mu.Unlock()
			switch {
			case strings.Contains(a, " -f "):
				env.anchor = true
				env.loads++
			case strings.Contains(a, "-F all"):
				env.anchor = false
				env.clears++
			case a == "-E":
				env.nextTok++
				tok := fmt.Sprint(env.nextTok)
				env.tokens[tok] = true
				return "Token : " + tok + "\n", nil
			case strings.HasPrefix(a, "-X "):
				delete(env.tokens, strings.TrimPrefix(a, "-X "))
			}
			return "", nil
		}
		if strings.HasSuffix(name, "sing-box") || strings.HasSuffix(name, "paqetiyoos") {
			return "", nil // `sing-box check`
		}
		return realRun(name, args...)
	}
	probeFn = func(string) Probe { return Probe{IP: "203.0.113.9", Country: "DE", LatencyMs: 12} }
	gidFn = func() int { return 0 }
	t.Cleanup(func() { run = realRun; probeFn = probeExit; gidFn = groupGID })
	return env
}

func pidsOf(s *Supervisor) (r []int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range []*proc{s.engine, s.sb} {
		if p != nil && p.cmd.Process != nil {
			r = append(r, p.cmd.Process.Pid)
		}
	}
	return
}

func waitState(s *Supervisor, want string, d time.Duration) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if s.stateIs(want) {
			return true
		}
	}
	return false
}

// A stale connection attempt must never bring back a process or a firewall rule
// after the user disconnected, whatever the interleaving.
func TestConnectDisconnectNeverLeaks(t *testing.T) {
	env := setupFake(t)
	s := newSupervisor()
	defer stopAndDrain(t, s)
	seen := map[int]bool{}
	rnd := rand.New(rand.NewSource(7))
	n := 40
	if testing.Short() {
		n = 10
	}
	for i := 0; i < n; i++ {
		s.Connect()
		switch rnd.Intn(3) {
		case 0:
		case 1:
			time.Sleep(time.Duration(rnd.Intn(80)) * time.Millisecond)
		case 2:
			waitState(s, "connected", 10*time.Second)
		}
		for _, p := range pidsOf(s) {
			seen[p] = true
		}
		if rnd.Intn(4) == 0 { // racing callers
			var wg sync.WaitGroup
			for j := 0; j < 3; j++ {
				wg.Add(2)
				go func() { defer wg.Done(); s.Connect() }()
				go func() { defer wg.Done(); s.Disconnect() }()
			}
			wg.Wait()
		}
		s.Disconnect()
		if p := pidsOf(s); len(p) != 0 {
			t.Fatalf("iteration %d: processes registered after Disconnect: %v", i, p)
		}
		env.mu.Lock()
		leaked := env.anchor || len(env.tokens) != 0
		env.mu.Unlock()
		if leaked {
			t.Fatalf("iteration %d: pf anchor/token left after Disconnect (anchor=%v tokens=%v)", i, env.anchor, env.tokens)
		}
		if !s.stateIs("disconnected") {
			t.Fatalf("iteration %d: state %q", i, s.state)
		}
	}
	// no child survives
	time.Sleep(300 * time.Millisecond)
	for pid := range seen {
		if syscall.Kill(pid, 0) == nil {
			// zombies are reaped by cmd.Wait; a live pid here is a leak
			if out, _ := run("/bin/ps", "-p", fmt.Sprint(pid), "-o", "stat="); strings.TrimSpace(out) != "" && !strings.HasPrefix(strings.TrimSpace(out), "Z") {
				t.Errorf("pid %d still running (%s)", pid, strings.TrimSpace(out))
			}
		}
	}
	if _, err := os.Stat(stateFile); err == nil {
		t.Error("state file must be removed after a clean disconnect")
	}
	_ = filepath.Join
}

func TestHonestConnectedState(t *testing.T) {
	setupFake(t)
	probeFn = func(string) Probe { return Probe{Error: "no route"} }
	s := newSupervisor()
	defer stopAndDrain(t, s)
	s.Connect()
	if !waitState(s, "no-internet", 10*time.Second) {
		t.Fatalf("a failed end-to-end probe must not show connected (state %s)", s.state)
	}
	probeFn = func(string) Probe { return Probe{IP: "203.0.113.9"} }
	if !waitState(s, "connected", 10*time.Second) {
		t.Fatalf("state must heal to connected once the exit answers (state %s)", s.state)
	}
}

// stopAndDrain disconnects and waits until a background probe is finished, so
// a test may safely restore the package-level fakes afterwards.
func stopAndDrain(t *testing.T, s *Supervisor) {
	s.Disconnect()
	for i := 0; i < 250; i++ {
		s.mu.Lock()
		pr := s.probing
		s.mu.Unlock()
		if !pr {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("a probe was still running after Disconnect")
}

func TestRecoverKillsOnlyRecordedProcs(t *testing.T) {
	setupFake(t)
	// an unrelated process whose name matches ours must survive recovery
	other := execSleep(t)
	defer other.Process.Kill()
	saveState(pfState{Token: "9", Procs: []procRec{{"engine", other.Process.Pid, "/usr/bin/not/ours"}}})
	recoverState(false)
	if syscall.Kill(other.Process.Pid, 0) != nil {
		t.Fatal("recovery killed a process that is not ours")
	}
}

// recoverState(true) must preserve the pf anchor and token so a Lockdown
// connection is never left unprotected while the helper restarts.
func TestRecoverPreservesPFWhenKeepPF(t *testing.T) {
	env := setupFake(t)
	// Simulate an active Lockdown connection: PF anchor loaded with a token.
	saveState(pfState{Token: "7", Procs: nil})
	env.mu.Lock()
	env.anchor = true
	env.tokens["7"] = true
	env.mu.Unlock()

	clearsBefore := env.clears
	recoverState(true) // keep PF

	env.mu.Lock()
	clearsAfter := env.clears
	anchorStill := env.anchor
	tokensStill := len(env.tokens)
	env.mu.Unlock()

	if clearsAfter != clearsBefore {
		t.Fatalf("recoverState(true) cleared PF (clears %d -> %d)", clearsBefore, clearsAfter)
	}
	if !anchorStill {
		t.Fatal("recoverState(true) dropped the anchor")
	}
	if tokensStill == 0 {
		t.Fatal("recoverState(true) released the token")
	}
	// State file must still be removed.
	if _, err := os.Stat(stateFile); err == nil {
		t.Error("state file must be removed after recovery")
	}
}

func execSleep(t *testing.T) *exec.Cmd {
	c := exec.Command("/bin/sleep", "60")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	return c
}

// A refused account is shown with its reason, the engine is left alone to retry
// at its own pace, and the connection comes up once the account is restored.
func TestRefusedAccountWaitsWithoutRestartingEngine(t *testing.T) {
	setupFake(t)
	old := refusedPoll
	refusedPoll = 50 * time.Millisecond
	t.Cleanup(func() { refusedPoll = old })
	os.MkdirAll(runDir, 0o755)
	marker := engineSock + ".refused"
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := newSupervisor()
	defer stopAndDrain(t, s)
	s.Connect()
	if !waitState(s, "reconnecting", 10*time.Second) {
		t.Fatal("refusal not shown")
	}
	s.mu.Lock()
	detail := s.detail
	s.mu.Unlock()
	if detail != "account refused: quota" {
		t.Fatalf("detail %q", detail)
	}
	before := pidsOf(s)
	time.Sleep(500 * time.Millisecond)
	if after := pidsOf(s); len(before) != 1 || len(after) != 1 || before[0] != after[0] {
		t.Fatalf("engine restarted while refused: %v -> %v", before, after)
	}
	os.Remove(marker)
	if !waitState(s, "connected", 10*time.Second) {
		t.Fatal("no recovery after the account was restored")
	}
}
