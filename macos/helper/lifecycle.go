package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Supervisor owns one connection lifecycle at a time.
//
// Concurrency model: Connect/Disconnect are serialized by lifeMu. A running
// connection is a single goroutine (loop) with a cancellable context. Every
// wait inside it honours the context, every started child is adopted under mu
// only if the context is still live, and Disconnect waits for the goroutine to
// finish before it tears down, so a stale attempt can never restore a process
// or a firewall rule after the user disconnected.
type Supervisor struct {
	lifeMu    sync.Mutex // serializes Connect/Disconnect/shutdown
	mu        sync.Mutex // protects everything below
	state     string     // disconnected connecting connected no-internet reconnecting waiting disconnecting
	detail    string
	hint      string
	since     time.Time
	want      bool
	ni        NetInfo
	pf        pfState
	engine    *proc
	sb        *proc
	probe     Probe
	events    []Event
	attempts  int
	lastOK    time.Time
	lastProbe time.Time
	probing   bool
	cancel    context.CancelFunc
	done      chan struct{}
	ec        *http.Client
}

func newSupervisor() *Supervisor {
	return &Supervisor{state: "disconnected", since: time.Now(), ec: unixClient(engineSock)}
}

func (s *Supervisor) stateIs(v string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state == v
}

// setIf changes state only while ctx is live: a cancelled attempt cannot
// overwrite "disconnected". The check and the write share the lock, so a
// background probe cannot restore a stale state after Disconnect.
func (s *Supervisor) setIf(ctx context.Context, state, detail string) {
	s.mu.Lock()
	ok := ctx.Err() == nil
	if ok {
		s.setLocked(state, detail)
	}
	s.mu.Unlock()
	if ok {
		s.logf("info", "state=%s %s", state, detail)
	}
}

func (s *Supervisor) runningLocked() bool {
	if s.done == nil {
		return false
	}
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// Connect starts the supervised connection; it returns at once.
func (s *Supervisor) Connect() error {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	s.mu.Lock()
	if s.runningLocked() {
		s.mu.Unlock()
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.cancel, s.done, s.want = cancel, done, true
	s.mu.Unlock()
	setWant(true)
	go func() { defer close(done); s.loop(ctx) }()
	return nil
}

// Disconnect is the user's request: stop, tear everything down, forget "want".
func (s *Supervisor) Disconnect() { s.stop(true) }

// shutdown is the helper's own exit (SIGTERM): same teardown, but "want" is
// kept so a restarted helper resumes the connection.
func (s *Supervisor) shutdown() { s.stop(false) }

func (s *Supervisor) stop(forget bool) {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.want = false
	s.mu.Unlock()
	if forget {
		setWant(false)
	}
	if cancel != nil {
		s.set("disconnecting", "")
		cancel()
		<-done // no attempt is alive past this point
	}
	s.teardown(true)
	s.set("disconnected", "")
}

// teardown stops the children and (clearPF) removes the anchor and token. It is
// only called when no attempt can run concurrently (Disconnect after the loop
// ended, or from the loop itself).
func (s *Supervisor) teardown(clearPF bool) {
	s.mu.Lock()
	sb, en := s.sb, s.engine
	s.sb, s.engine = nil, nil
	s.pf.Procs = nil
	tok := s.pf.Token
	if clearPF {
		s.pf.Token = ""
	}
	cur := s.pf
	s.mu.Unlock()
	if sb != nil {
		sb.stop(5 * time.Second)
	}
	if en != nil {
		en.stop(3 * time.Second)
	}
	if clearPF {
		pfClear(tok)
		cur = pfState{}
	}
	saveState(cur)
}

// adopt records a freshly started child, or stops it at once if the attempt was
// cancelled meanwhile.
func (s *Supervisor) adopt(ctx context.Context, p *proc, slot **proc) error {
	s.mu.Lock()
	if ctx.Err() != nil {
		s.mu.Unlock()
		p.stop(2 * time.Second)
		return ctx.Err()
	}
	*slot = p
	s.pf.Procs = append(s.pf.Procs, procRec{p.name, p.cmd.Process.Pid, p.exe})
	cur := s.pf
	s.mu.Unlock()
	saveState(cur)
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// loop connects, then watches health, network changes, sleep/wake and process
// liveness. While reconnecting the pf kill switch stays in place.
func (s *Supervisor) loop(ctx context.Context) {
	attempts := 0
	for ctx.Err() == nil {
		st := loadSettings()
		err := s.connectOnce(ctx, st)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			attempts = 0
			if !s.watch(ctx, st) {
				return
			}
			if !loadSettings().AutoReconnect {
				s.logf("info", "connection lost; auto-reconnect is off")
				s.teardown(true)
				s.mu.Lock()
				s.want = false
				s.mu.Unlock()
				setWant(false)
				s.setIf(ctx, "disconnected", "connection lost (auto-reconnect off)")
				return
			}
		} else {
			s.logf("error", "connect failed: %v", err)
			s.failHint(err)
			s.teardown(false)
			if !st.AutoReconnect || strings.Contains(err.Error(), "other VPN active") || strings.Contains(err.Error(), "no profile") {
				// not transient: no retry loop
				s.mu.Lock()
				s.want = false
				s.mu.Unlock()
				setWant(false)
				s.teardown(true)
				s.setIf(ctx, "disconnected", "connect failed: "+err.Error())
				return
			}
		}
		attempts++
		s.mu.Lock()
		s.attempts = attempts
		s.mu.Unlock()
		d := time.Duration(1<<min(attempts, 5)) * time.Second
		s.setIf(ctx, "reconnecting", fmt.Sprintf("retry in %s (attempt %d)", d, attempts))
		if !sleepCtx(ctx, d) {
			return
		}
	}
}

func (s *Supervisor) connectOnce(ctx context.Context, st Settings) error {
	p, err := loadProfile()
	if err != nil {
		return fmt.Errorf("no profile configured: %v", err)
	}
	if err := p.validate(); err != nil {
		return err
	}
	srv, sport, _ := splitHostPortIP(p.Server)
	s.setIf(ctx, "connecting", "detecting network")
	if v := otherVPN(); v != "" {
		return fmt.Errorf("other VPN active on %s: disconnect it first", v)
	}
	ni, err := detectNet()
	if err != nil {
		s.setIf(ctx, "waiting", err.Error())
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	s.ni = ni
	tok := s.pf.Token
	s.mu.Unlock()
	gid := gidFn()
	if st.KillSwitch && gid == 0 {
		return fmt.Errorf("kill switch needs the %s group: reinstall the helper", egressGroup)
	}

	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return err
	}
	// Kill-switch/RST rules first, so nothing leaks while the tunnel is built.
	tok, err = pfLoad(pfRules(srv, sport, p.LocalPort, st.KillSwitch), tok, st.KillSwitch)
	s.mu.Lock()
	s.pf.Token = tok
	cur := s.pf
	s.mu.Unlock()
	saveState(cur)
	if err != nil {
		return err
	}

	s.setIf(ctx, "connecting", "starting Paqetiyoos engine")
	cfgPath, err := writeEngineConfig(p, ni, engineSock, runDir)
	if err != nil {
		return err
	}
	os.Remove(engineSock)
	en, err := startProc("engine", filepath.Join(binDir, "paqetiyoos"), []string{"run", "-c", cfgPath}, "engine.log", 0)
	if err != nil {
		return err
	}
	if err := s.adopt(ctx, en, &s.engine); err != nil {
		return err
	}
	var stat struct {
		Sessions []struct {
			State string  `json:"state"`
			RTT   float64 `json:"rtt_ms"`
		} `json:"sessions"`
		Refused string `json:"account_refused"`
	}
	deadline := time.Now().Add(40 * time.Second)
	for ok := false; !ok; {
		if !en.alive() {
			return fmt.Errorf("engine exited: see engine.log")
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("session timeout: server did not answer")
		}
		stat.Refused = ""
		up := getJSON(s.ec, "/v1/status", &stat) == nil
		if up && stat.Refused != "" {
			if !st.AutoReconnect {
				return fmt.Errorf("%s", refusedText(stat.Refused))
			}
			// The engine keeps asking at its own slow pace; restarting it would
			// only make it ask more often.
			s.setIf(ctx, "reconnecting", refusedText(stat.Refused))
			deadline = time.Now().Add(40 * time.Second)
			if now, err := detectNet(); err != nil {
				return err
			} else if !sameNet(now, ni) {
				return fmt.Errorf("network changed while connecting")
			}
			if !sleepCtx(ctx, refusedPoll) {
				return ctx.Err()
			}
			continue
		}
		if up && len(stat.Sessions) > 0 && stat.Sessions[0].State == "healthy" && stat.Sessions[0].RTT > 0 {
			ok = true
		} else if !sleepCtx(ctx, 500*time.Millisecond) {
			return ctx.Err()
		}
	}
	if err := getJSON(s.ec, "/v1/exits", nil); err != nil {
		return fmt.Errorf("session up but exit list failed (server too old or key mismatch?): %v", err)
	}

	s.setIf(ctx, "connecting", "starting routing engine")
	dom := st.DomesticDNS
	if len(dom) == 0 {
		dom = systemDNS(ni)
	}
	sbPath := filepath.Join(runDir, "sing-box.json")
	if err := os.WriteFile(sbPath, renderSingbox(st, dom, srv, filepath.Join(supportDir, "rules")), 0o600); err != nil {
		return err
	}
	if out, err := run(filepath.Join(binDir, "sing-box"), "check", "-c", sbPath); err != nil {
		return fmt.Errorf("routing config invalid: %s", strings.TrimSpace(out))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sb, err := startProc("sing-box", filepath.Join(binDir, "sing-box"), []string{"run", "-c", sbPath, "-D", runDir}, "sing-box.log", gid)
	if err != nil {
		return err
	}
	if err := s.adopt(ctx, sb, &s.sb); err != nil {
		return err
	}
	deadline = time.Now().Add(20 * time.Second)
	for {
		if !sb.alive() {
			return fmt.Errorf("routing engine exited: see sing-box.log")
		}
		if out, _ := run("/sbin/ifconfig", tunName); strings.Contains(out, "UP") && strings.Contains(out, "inet 172.19.0.1") {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("tunnel interface did not come up")
		}
		if !sleepCtx(ctx, 300*time.Millisecond) {
			return ctx.Err()
		}
	}
	s.recordProbe(ctx, probeFn(""))
	return nil
}

// recordProbe stores the observed exit and sets the honest state: "connected"
// only when traffic really reaches the internet through the exit.
func (s *Supervisor) recordProbe(ctx context.Context, pr Probe) {
	if ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	s.probe = pr
	s.lastProbe = time.Now()
	if pr.Error == "" {
		s.lastOK = time.Now()
	}
	s.mu.Unlock()
	if pr.Error != "" {
		s.logf("warn", "end-to-end probe failed: %s", pr.Error)
		s.setIf(ctx, "no-internet", "tunnel is up but the exit is not reachable: "+pr.Error)
		return
	}
	s.setIf(ctx, "connected", fmt.Sprintf("exit %s", pr.IP))
}

// maybeProbe runs one end-to-end probe in the background if none is running
// and the last one is older than min. It never blocks the watcher.
func (s *Supervisor) maybeProbe(ctx context.Context, min time.Duration) {
	s.mu.Lock()
	if s.probing || time.Since(s.lastProbe) < min {
		s.mu.Unlock()
		return
	}
	s.probing = true
	s.mu.Unlock()
	go func() {
		pr := probeFn("")
		s.recordProbe(ctx, pr)
		// Only now is the probe fully finished: tests wait for this flag
		// before restoring the package-level fakes.
		s.mu.Lock()
		s.probing = false
		s.mu.Unlock()
	}()
}

// watch returns false when cancelled, true to reconnect.
func (s *Supervisor) watch(ctx context.Context, st Settings) bool {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	failedSince := time.Time{}
	last := time.Now().Round(0) // wall clock: monotonic time does not advance during sleep
	ticks := 0
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
		}
		ticks++
		now := time.Now().Round(0)
		gap := now.Sub(last)
		last = now
		if gap > 8*time.Second {
			s.logf("info", "wake from sleep detected (gap %s): reconnecting", gap.Round(time.Second))
			s.teardown(false)
			return true
		}
		s.mu.Lock()
		en, sb, cur := s.engine, s.sb, s.ni
		s.mu.Unlock()
		if !en.alive() {
			s.logf("warn", "engine exited")
			s.teardown(false)
			return true
		}
		if !sb.alive() {
			s.logf("warn", "routing engine exited")
			s.teardown(false)
			return true
		}
		if ni, err := detectNet(); err != nil {
			s.setIf(ctx, "waiting", "network lost: "+err.Error())
			s.teardown(false)
			return true
		} else if !sameNet(ni, cur) {
			s.logf("info", "network changed %s/%s -> %s/%s", cur.Iface, cur.IP, ni.Iface, ni.IP)
			s.teardown(false)
			return true
		}
		var stat struct {
			Sessions []struct {
				State string `json:"state"`
			} `json:"sessions"`
			Refused string `json:"account_refused"`
		}
		if getJSON(s.ec, "/v1/status", &stat) == nil && len(stat.Sessions) > 0 {
			ss := stat.Sessions[0].State
			if ss == "healthy" || ss == "degraded" {
				failedSince = time.Time{}
				switch {
				case s.stateIs("reconnecting"):
					s.maybeProbe(ctx, 5*time.Second)
				case s.stateIs("no-internet"):
					s.maybeProbe(ctx, 5*time.Second) // heals once the exit answers
				case ticks%30 == 0:
					s.maybeProbe(ctx, 60*time.Second) // keep "connected" honest
				}
			} else {
				if failedSince.IsZero() {
					failedSince = time.Now()
					s.setIf(ctx, "reconnecting", "transport session "+ss)
				}
				if stat.Refused != "" { // the engine recovers by itself, see connectOnce
					failedSince = time.Now()
					s.setIf(ctx, "reconnecting", refusedText(stat.Refused))
				}
				if time.Since(failedSince) > 60*time.Second {
					s.logf("warn", "session unrecovered for 60s; restarting")
					s.teardown(false)
					return true
				}
			}
		}
	}
}

// ---- persisted intent -----------------------------------------------------

// setWant records whether the user wants to be connected, so a helper restart
// (crash, KeepAlive) resumes the connection instead of silently dropping it.
func setWant(v bool) {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	writeJSON("want.json", map[string]bool{"want": v})
}

func loadWant() bool {
	var w map[string]bool
	if readJSON("want.json", &w) != nil {
		return false
	}
	return w["want"]
}

var gidFn = groupGID

func groupGID() int {
	out, err := run("/usr/bin/dscl", ".", "-read", "/Groups/"+egressGroup, "PrimaryGroupID")
	if err != nil {
		return 0
	}
	f := strings.Fields(out)
	if len(f) == 2 {
		if n, err := strconv.Atoi(f[1]); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

// refusedPoll paces the wait for a refused account to be restored.
var refusedPoll = 3 * time.Second

// refusedText words the engine's refusal reason; explain has a hint for each.
func refusedText(reason string) string {
	if reason == "server_key" {
		return "connection refused: server_key"
	}
	return "account refused: " + reason
}
