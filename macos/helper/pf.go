package main

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
)

var tokenRe = regexp.MustCompile(`Token\s*:\s*(\d+)`)

// pfRules renders the anchor body.
//
//  1. RST suppression: the engine speaks raw TCP through pcap, so the kernel
//     sees unexpected segments and would answer with RST, tearing the path
//     down. Drop only RSTs from the engine's fixed port to the server.
//  2. Kill switch (optional): on every physical interface (en*, bridge*) only
//     sockets whose group is the dedicated _paqetiyoos group (set on the
//     routing engine and nothing else; other root processes get no pass) and
//     LAN/link-local traffic may leave; everything else is dropped, so a dead
//     tunnel cannot leak. Wildcards (not the interfaces detected at connect
//     time) keep the block in force across Wi-Fi/Ethernet and address changes.
//     pcap-injected engine frames bypass pf by construction.
func pfRules(server netip.Addr, serverPort string, localPort int, killSwitch bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "block drop out quick proto tcp from any port %d to %s port %s flags R/R\n", localPort, server, serverPort)
	if killSwitch {
		set := "{ en* bridge* }"
		b.WriteString("pass out quick on " + set + " proto { tcp udp } all group " + egressGroup + "\n")
		b.WriteString("pass out quick on " + set + " inet from any to { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 255.255.255.255 }\n")
		b.WriteString("pass out quick on " + set + " inet6 from any to { fe80::/10 ff02::/16 }\n")
		b.WriteString("pass out quick on " + set + " proto { tcp udp } from any port { 67 68 546 547 } to any\n") // DHCP
		b.WriteString("block drop out quick on " + set + " all\n")
	}
	return b.String()
}

// anchorWired reports whether the main pf ruleset actually evaluates our
// anchor (directly or through the com.apple wildcard that /etc/pf.conf uses).
// An anchor that nothing references is dead: its rules are never consulted.
func anchorWired() (wired bool, mainRules string, err error) {
	out, err := run("/sbin/pfctl", "-sr")
	if err != nil {
		return false, out, err
	}
	return strings.Contains(out, anchorName) || strings.Contains(out, "com.apple/*"), out, nil
}

// ensureAnchorWired closes the "loaded but never evaluated" hole: on a stock
// Mac pf is disabled and no ruleset is loaded into the kernel, so loading only
// our anchor would leave the kill switch silently ineffective. If the kernel
// has no main ruleset at all, the system default /etc/pf.conf is loaded (which
// wires com.apple/*); any custom ruleset that does not evaluate the anchor is
// the user's and is never overwritten - connecting fails instead.
func ensureAnchorWired() error {
	wired, mainRules, err := anchorWired()
	if err != nil {
		return fmt.Errorf("pfctl -sr: %v", err)
	}
	if wired {
		return nil
	}
	if strings.TrimSpace(mainRules) != "" {
		return fmt.Errorf("pf already has a custom ruleset that does not evaluate %q; refusing to overwrite it (add the anchor or disable pf)", anchorName)
	}
	if out, err := run("/sbin/pfctl", "-f", "/etc/pf.conf"); err != nil {
		return fmt.Errorf("pfctl -f /etc/pf.conf: %v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// pfLoad installs the anchor rules (in a file under runDir, root-only) and takes
// one enable-reference if the caller has none. It returns the token to keep.
func pfLoad(rules, token string) (string, error) {
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return token, err
	}
	if err := ensureAnchorWired(); err != nil {
		return token, err
	}
	f, err := os.CreateTemp(runDir, "pf-*.conf")
	if err != nil {
		return token, err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return token, err
	}
	if _, err := f.WriteString(rules); err != nil {
		f.Close()
		return token, err
	}
	if err := f.Close(); err != nil {
		return token, err
	}
	if out, err := run("/sbin/pfctl", "-a", anchorName, "-f", f.Name()); err != nil {
		return token, fmt.Errorf("pfctl load: %v: %s", err, strings.TrimSpace(out))
	}
	if token == "" {
		out, _ := run("/sbin/pfctl", "-E")
		if m := tokenRe.FindStringSubmatch(out); m != nil {
			token = m[1]
		}
	}
	return token, nil
}

// pfClear removes only our anchor and releases only our enable-reference, so
// the user's own pf configuration and state are untouched.
func pfClear(token string) {
	run("/sbin/pfctl", "-a", anchorName, "-F", "all")
	if token != "" {
		run("/sbin/pfctl", "-X", token)
	}
}
