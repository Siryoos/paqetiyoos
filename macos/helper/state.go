package main

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Crash-safe state: the pf enable token and the exact child processes this
// helper started (pid + executable path). Recovery touches only those.
var stateFile = "/var/db/paqetiyoos-state.json"

type procRec struct {
	Name string `json:"name"`
	PID  int    `json:"pid"`
	Exe  string `json:"exe"`
}

type pfState struct {
	Token string    `json:"Token"`
	Procs []procRec `json:"Procs,omitempty"`
}

var stateMu sync.Mutex

// saveState replaces the file atomically (tmp + fsync + rename): a crash can
// never leave a half-written state that recovery would ignore.
func saveState(p pfState) {
	stateMu.Lock()
	defer stateMu.Unlock()
	if p.Token == "" && len(p.Procs) == 0 {
		os.Remove(stateFile)
		os.Remove(stateFile + ".tmp")
		return
	}
	b, _ := json.Marshal(p)
	tmp := stateFile + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	if _, err := f.Write(b); err == nil {
		f.Sync()
	}
	f.Close()
	os.Chmod(tmp, 0o600)
	os.Rename(tmp, stateFile)
}

// killRecorded stops a recorded child only if the pid still runs the very
// executable we recorded under our install dir (guards against pid reuse and
// never matches by name).
func killRecorded(r procRec) {
	if r.PID <= 1 || !strings.HasPrefix(r.Exe, binDir+"/") {
		return
	}
	same := func() bool {
		out, _ := run("/bin/ps", "-p", strconv.Itoa(r.PID), "-o", "comm=")
		return strings.TrimSpace(out) == r.Exe
	}
	if !same() {
		return
	}
	syscall.Kill(-r.PID, syscall.SIGTERM)
	for i := 0; i < 30; i++ {
		if !same() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	if same() {
		syscall.Kill(-r.PID, syscall.SIGKILL)
	}
}

// recoverState removes what a previous helper left behind: the recorded child
// processes, and (unless keepPF is true) the pf anchor and enable reference.
// Used at helper start and by the installer (-recover).
//
// keepPF=true preserves the kill-switch anchor across a helper crash so a
// Lockdown connection is never left unprotected while the helper restarts. The
// installer always passes keepPF=false so uninstall fully restores networking.
func recoverState(keepPF bool) {
	var st pfState
	if b, err := os.ReadFile(stateFile); err == nil {
		json.Unmarshal(b, &st)
	}
	for _, r := range st.Procs {
		killRecorded(r)
	}
	if !keepPF {
		pfClear(st.Token) // always clears our anchor; releases the token when known
	}
	os.Remove(stateFile)
	os.Remove(stateFile + ".tmp")
}
