package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// Probe is an observed exit identity.
var probeFn = probeExit

type Probe struct {
	Exit      string  `json:"exit"`
	IP        string  `json:"ip"`
	Country   string  `json:"country"`
	LatencyMs float64 `json:"latency_ms"`
	At        int64   `json:"at"`
	Error     string  `json:"error,omitempty"`
}

// socksHTTPSGet performs one HTTPS GET through the local engine SOCKS5. With
// exit != "" the single connection is pinned to that exit (user "exit",
// password <tag>); the global selection is untouched.
func socksHTTPSGet(exit, host, path string) ([]byte, time.Duration, error) {
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		return nil, 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(25 * time.Second))
	if exit != "" {
		c.Write([]byte{5, 1, 2})
	} else {
		c.Write([]byte{5, 1, 0})
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil || rep[0] != 5 {
		return nil, 0, fmt.Errorf("socks negotiate: %v", err)
	}
	if exit != "" {
		if rep[1] != 2 {
			return nil, 0, fmt.Errorf("engine does not allow per-connection exit selection")
		}
		a := append([]byte{1, 4}, "exit"...)
		a = append(a, byte(len(exit)))
		a = append(a, exit...)
		c.Write(a)
		ar := make([]byte, 2)
		if _, err := io.ReadFull(c, ar); err != nil || ar[1] != 0 {
			return nil, 0, fmt.Errorf("exit selection refused")
		}
	}
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = append(req, 1, 187) // :443
	c.Write(req)
	h := make([]byte, 4)
	if _, err := io.ReadFull(c, h); err != nil {
		return nil, 0, err
	}
	if h[1] != 0 {
		return nil, 0, fmt.Errorf("connect via exit failed (socks rep %d)", h[1])
	}
	skip := map[byte]int{1: 6, 4: 18}[h[3]]
	if h[3] == 3 {
		l := make([]byte, 1)
		io.ReadFull(c, l)
		skip = int(l[0]) + 2
	}
	io.CopyN(io.Discard, c, int64(skip))
	tc := tls.Client(c, &tls.Config{ServerName: host})
	if err := tc.Handshake(); err != nil {
		return nil, 0, err
	}
	fmt.Fprintf(tc, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: paqetiyoos-probe\r\nAccept: application/json\r\nConnection: close\r\n\r\n", path, host)
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 {
		return nil, 0, fmt.Errorf("%s returned %s", host, resp.Status)
	}
	return b, time.Since(t0), nil
}

// probeExit asks public IP services (generic requests, no identifiers).
func probeExit(exit string) Probe {
	p := Probe{Exit: exit, At: time.Now().Unix()}
	type svc struct{ host, path, ipKey, ccKey string }
	for _, s := range []svc{{"ipinfo.io", "/json", "ip", "country"}, {"ifconfig.co", "/json", "ip", "country_iso"}} {
		b, d, err := socksHTTPSGet(exit, s.host, s.path)
		if err != nil {
			p.Error = err.Error()
			continue
		}
		var m map[string]any
		if json.Unmarshal(b, &m) != nil {
			p.Error = "unparseable reply from " + s.host
			continue
		}
		p.IP, _ = m[s.ipKey].(string)
		p.Country, _ = m[s.ccKey].(string)
		p.LatencyMs = float64(d.Microseconds()) / 1000
		p.Error = ""
		if p.IP != "" {
			return p
		}
	}
	return p
}

func explain(err string) string {
	e := strings.ToLower(err)
	switch {
	case strings.Contains(e, "bpf") || strings.Contains(e, "permission denied") || strings.Contains(e, "operation not permitted"):
		return "The helper lacks permission to capture packets. Reinstall the helper (Settings > Helper > Reinstall)."
	case strings.Contains(e, "router mac"):
		return "Could not find your router on the local network. Check Wi-Fi/Ethernet and retry."
	case strings.Contains(e, "no physical default route"):
		return "No internet uplink found (offline). The app will reconnect when a network appears."
	case strings.Contains(e, "other vpn"):
		return "Another VPN is carrying internet traffic. Disconnect it first; Paqetiyoos never modifies other VPN profiles."
	case strings.Contains(e, "refused: server_key"):
		return "The server presented a different key than the profile expects, so nothing was sent to it. Ask your provider whether the server key changed and import a new profile."
	case strings.Contains(e, "account refused"):
		return "The server refuses this account (expired, disabled, out of traffic or wrong token). Contact your provider; import a new profile if you were given one."
	case strings.Contains(e, "session") || strings.Contains(e, "timeout"):
		return "The Paqetiyoos server did not answer. It may be down, the key may differ, or the network blocks raw TCP to that port."
	case strings.Contains(e, "no such file") && strings.Contains(e, "sing-box"):
		return "The bundled routing engine is missing. Reinstall the app."
	}
	return ""
}
