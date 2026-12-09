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
//  2. Kill switch (optional): on the physical interfaces only root-owned
//     sockets (this helper, the engine, sing-box) and LAN/link-local traffic
//     may leave; everything else is dropped, so a dead tunnel cannot leak.
//     pcap-injected engine frames bypass pf by construction.
func pfRules(server netip.Addr, serverPort string, localPort int, killSwitch bool, ifaces []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "block drop out quick proto tcp from any port %d to %s port %s flags R/R\n", localPort, server, serverPort)
	if killSwitch && len(ifaces) > 0 {
		set := "{ " + strings.Join(ifaces, " ") + " }"
		b.WriteString("pass out quick on " + set + " proto { tcp udp } all user 0\n")
		b.WriteString("pass out quick on " + set + " inet from any to { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 255.255.255.255 }\n")
		b.WriteString("pass out quick on " + set + " inet6 from any to { fe80::/10 ff02::/16 }\n")
		b.WriteString("pass out quick on " + set + " proto { tcp udp } from any port { 67 68 546 547 } to any\n") // DHCP
		b.WriteString("block drop out quick on " + set + " all\n")
	}
	return b.String()
}

type pfState struct{ Token string }

func pfLoad(rules string, st *pfState) error {
	f, err := os.CreateTemp("", "paqetiyoos-pf-*.conf")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	f.WriteString(rules)
	f.Close()
	if out, err := run("/sbin/pfctl", "-a", anchorName, "-f", f.Name()); err != nil {
		return fmt.Errorf("pfctl load: %v: %s", err, strings.TrimSpace(out))
	}
	if st.Token == "" {
		out, _ := run("/sbin/pfctl", "-E")
		if m := tokenRe.FindStringSubmatch(out); m != nil {
			st.Token = m[1]
		}
	}
	return nil
}

// pfClear removes only our anchor and releases only our enable-reference, so
// the user's own pf configuration and state are untouched.
func pfClear(st *pfState) {
	run("/sbin/pfctl", "-a", anchorName, "-F", "all")
	if st.Token != "" {
		run("/sbin/pfctl", "-X", st.Token)
		st.Token = ""
	}
}
