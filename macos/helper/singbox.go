package main

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
)

type J = map[string]any

var privateCIDRs = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "224.0.0.0/4", "fc00::/7", "fe80::/10"}

func splitAlwaysDirect(list []string) (cidrs, domains []string) {
	for _, d := range list {
		if isCIDR(d) {
			cidrs = append(cidrs, d)
		} else {
			domains = append(domains, strings.TrimPrefix(d, "."))
		}
	}
	return
}

// singboxConfig renders the routing engine config.
//
// Policy (first match wins):
//  1. DNS (port 53 / sniffed dns) is hijacked into sing-box's own resolver: no
//     DNS packet ever leaves the machine except through the chosen path.
//  2. Private/LAN/CGNAT/link-local and the user's always-direct entries: direct.
//  3. Iran split (optional): geoip-ir / geosite-ir rule sets and *.ir: direct.
//  4. Any other UDP: rejected (the transport is TCP-only; browsers fall back
//     from QUIC to TCP). No UDP ever reaches the tunnel.
//  5. Everything else TCP: the Paqetiyoos SOCKS5 outbound (selected exit).
//
// DNS: Iranian names resolve through the domestic resolver (direct); all
// others through DoH sent via the tunnel; AAAA answers are suppressed
// (ipv4_only) and IPv6 captured by the TUN is rejected, so there is no IPv6
// path around the tunnel.
func singboxConfig(s Settings, domestic []string, server netip.Addr, ruleDir string) J {
	cidrs, domains := splitAlwaysDirect(s.AlwaysDirect)
	direct := append([]string{}, privateCIDRs...)
	direct = append(direct, cidrs...)
	if server.Is4() || server.Is6() {
		direct = append(direct, netip.PrefixFrom(server, server.BitLen()).String()) // defence in depth: never loop the transport
	}

	dnsServers := []J{}
	dom := domestic
	if len(dom) == 0 {
		dom = []string{"192.168.0.1"}
	}
	for i, d := range dom {
		t := "domestic"
		if i > 0 {
			t = "domestic" + string(rune('0'+i))
		}
		dnsServers = append(dnsServers, J{"type": "udp", "tag": t, "server": d})
	}
	intl := s.InternationalDNS
	if intl == "" {
		intl = "1.1.1.1"
	}
	dnsServers = append(dnsServers, J{"type": "https", "tag": "intl", "server": intl, "detour": "proxy"})

	dnsRules := []J{}
	if len(domains) > 0 {
		dnsRules = append(dnsRules, J{"domain_suffix": domains, "server": "domestic"})
	}
	ruleSets := []J{}
	routeRules := []J{
		{"action": "sniff", "timeout": "300ms"},
		{"protocol": "dns", "action": "hijack-dns"},
		{"port": 53, "action": "hijack-dns"},
		{"ip_version": 6, "action": "reject"},
		{"ip_cidr": direct, "outbound": "direct"},
	}
	if len(domains) > 0 {
		routeRules = append(routeRules, J{"domain_suffix": domains, "outbound": "direct"})
	}
	if s.IranSplit {
		dnsRules = append(dnsRules, J{"domain_suffix": []string{"ir"}, "server": "domestic"}, J{"rule_set": []string{"geosite-ir"}, "server": "domestic"})
		ruleSets = append(ruleSets,
			J{"type": "local", "tag": "geoip-ir", "format": "binary", "path": filepath.Join(ruleDir, "geoip-ir.srs")},
			J{"type": "local", "tag": "geosite-ir", "format": "binary", "path": filepath.Join(ruleDir, "geosite-ir.srs")})
		routeRules = append(routeRules,
			J{"domain_suffix": []string{"ir"}, "outbound": "direct"},
			J{"rule_set": []string{"geosite-ir", "geoip-ir"}, "outbound": "direct"})
	}
	routeRules = append(routeRules, J{"network": "udp", "action": "reject"})

	cfg := J{
		"log": J{"level": "warn", "timestamp": true},
		"dns": J{"servers": dnsServers, "rules": dnsRules, "final": "intl", "strategy": "ipv4_only"},
		"inbounds": []J{{
			"type": "tun", "tag": "tun-in", "interface_name": tunName,
			"address": []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
			"mtu":     1400, "auto_route": true, "strict_route": true, "stack": "system",
		}},
		"outbounds": []J{
			{"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 1080, "version": "5"},
			{"type": "direct", "tag": "direct"},
		},
		"route": J{
			"rules": routeRules, "rule_set": ruleSets, "final": "proxy",
			"auto_detect_interface": true, "default_domain_resolver": "domestic",
		},
	}
	return cfg
}

func renderSingbox(s Settings, domestic []string, server netip.Addr, ruleDir string) []byte {
	b, _ := json.MarshalIndent(singboxConfig(s, domestic, server, ruleDir), "", "  ")
	return b
}

// engineYAML renders the Paqetiyoos client config for the detected uplink.
func engineYAML(p Profile, ni NetInfo, sock string) string {
	var b strings.Builder
	w := func(f string, a ...any) { b.WriteString(sprintf(f, a...)) }
	w("role: client\nlog:\n  level: warn\n")
	w("socks5:\n  - listen: \"%s\"\n    exit_override: true\n", socksAddr)
	w("network:\n  interface: \"%s\"\n  ipv4:\n    addr: \"%s:%d\"\n    router_mac: \"%s\"\n", ni.Iface, ni.IP, p.LocalPort, ni.RouterMAC)
	w("  tcp:\n    local_flag: [\"PA\"]\n    remote_flag: [\"PA\"]\n")
	w("server:\n  addr: \"%s\"\n", p.Server)
	w("transport:\n  protocol: kcp\n  conn: 1\n  connect_ack: true\n  kcp:\n    mode: fast\n    block: %s\n    key: \"%s\"\n", p.Block, p.Key)
	if p.Sndwnd > 0 {
		w("    sndwnd: %d\n", p.Sndwnd)
	}
	if p.Rcvwnd > 0 {
		w("    rcvwnd: %d\n", p.Rcvwnd)
	}
	if p.MTU > 0 {
		w("    mtu: %d\n", p.MTU)
	}
	if p.Exit != "" {
		w("exit: \"%s\"\n", p.Exit)
	}
	w("control:\n  socket: \"%s\"\n", sock)
	return b.String()
}

func sortedUnique(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		m[s] = true
	}
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
