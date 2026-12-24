package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/goccy/go-yaml"

	"paqet/internal/profile"
)

// Secret files of an engine that uses an account, in runDir with mode 0600.
const (
	engineKeyFile   = "engine.key"
	engineTokenFile = "engine.token"
)

// engineYAML renders the Paqetiyoos client config for the detected uplink. It
// goes through the YAML library: a value can never add a key.
//
// A profile with an account runs in strict mode over pinned TLS and refers to
// its secrets by file; secretDir is where writeEngineConfig puts them.
func engineYAML(p Profile, ni NetInfo, sock, secretDir string) (string, error) {
	kcp := J{"mode": "fast", "block": p.Block}
	if p.Mode != "" {
		kcp["mode"] = p.Mode
	}
	if p.Sndwnd > 0 {
		kcp["sndwnd"] = p.Sndwnd
	}
	if p.Rcvwnd > 0 {
		kcp["rcvwnd"] = p.Rcvwnd
	}
	if p.MTU > 0 {
		kcp["mtu"] = p.MTU
	}
	// conn stays 1: the kill-switch rules depend on one fixed source port.
	transport := J{"protocol": "kcp", "conn": 1, "connect_ack": true, "kcp": kcp}
	flags := []string{"PA"}
	c := J{
		"role":   "client",
		"log":    J{"level": "warn"},
		"socks5": []J{{"listen": socksAddr, "exit_override": true}},
		"network": J{
			"interface": ni.Iface,
			"ipv4":      J{"addr": net.JoinHostPort(ni.IP, strconv.Itoa(p.LocalPort)), "router_mac": ni.RouterMAC},
			"tcp":       J{"local_flag": flags, "remote_flag": flags},
		},
		"server":    J{"addr": p.Server},
		"transport": transport,
		"control":   J{"socket": sock},
	}
	if p.Exit != "" {
		c["exit"] = p.Exit
	}
	if len(p.TLSPins) > 0 {
		transport["tls"] = J{"enabled": true, "server_spki_sha256": p.TLSPins}
	}
	if p.AccountID != "" {
		kcp["key_file"] = filepath.Join(secretDir, engineKeyFile)
		kcp["smuxktimeout"] = int(profile.KeepaliveTimeout / time.Second)
		c["account"] = J{"id": p.AccountID, "token_file": filepath.Join(secretDir, engineTokenFile)}
		c["security"] = J{"strict": true}
	} else {
		kcp["key"] = p.Key
	}
	b, err := yaml.Marshal(c)
	return string(b), err
}

// writeEngineConfig writes the engine configuration and, for an account, its
// secret files into dir and returns the path of the configuration.
func writeEngineConfig(p Profile, ni NetInfo, sock, dir string) (string, error) {
	y, err := engineYAML(p, ni, sock, dir)
	if err != nil {
		return "", err
	}
	files := map[string]string{"engine.yaml": y}
	if p.AccountID != "" {
		files[engineKeyFile], files[engineTokenFile] = p.Key+"\n", p.AccountToken+"\n"
	}
	for name, data := range files {
		path := filepath.Join(dir, name)
		os.Remove(path) // WriteFile would keep the mode of an existing file
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			return "", err
		}
	}
	return filepath.Join(dir, "engine.yaml"), nil
}

// importProfile converts a portable profile (NODE-API.md section 9).
func importProfile(r io.Reader, old Profile) (Profile, error) {
	d, err := profile.Parse(r)
	if err != nil {
		return Profile{}, err
	}
	host, _, _ := net.SplitHostPort(d.Server.Addr)
	if ip := net.ParseIP(host); ip == nil || ip.To4() == nil {
		return Profile{}, fmt.Errorf("the macOS app needs a profile whose server is an IPv4 address: host names cannot be resolved before the tunnel is up")
	}
	p := Profile{
		Name: d.Name, Server: d.Server.Addr, Key: d.Transport.Key, Block: d.Transport.Block, Exit: d.Exit,
		LocalPort: old.LocalPort, MTU: d.Transport.MTU, Mode: d.Transport.Mode,
		AccountID: d.Account.ID, AccountToken: d.Account.Token, TLSPins: d.Server.TLSSPKISHA256,
	}
	if !nameRe.MatchString(p.Name) { // only a label; the helper stores plain ASCII
		p.Name = "Imported profile"
	}
	return p, p.validate()
}

// mergeProfile completes what the GUI sent with what it does not know or never
// sends back. A GUI save must not strip the account or the TLS pins: that would
// silently downgrade the connection. Only a new server entered together with a
// new key is a different, manually configured profile.
func mergeProfile(p, old Profile) Profile {
	if old.Server == "" || (p.Key != "" && p.Server != old.Server) {
		return p
	}
	if p.Key == "" {
		p.Key = old.Key
	}
	if p.Mode == "" {
		p.Mode = old.Mode
	}
	if p.Sndwnd == 0 {
		p.Sndwnd = old.Sndwnd
	}
	if p.Rcvwnd == 0 {
		p.Rcvwnd = old.Rcvwnd
	}
	if p.MTU == 0 {
		p.MTU = old.MTU
	}
	if p.AccountID == "" {
		p.AccountID = old.AccountID
	}
	if p.AccountToken == "" && p.AccountID == old.AccountID {
		p.AccountToken = old.AccountToken
	}
	if len(p.TLSPins) == 0 {
		p.TLSPins = old.TLSPins
	}
	return p
}

// public returns p without its secrets.
func (p Profile) public() Profile {
	p.Key, p.AccountToken = "", ""
	return p
}
