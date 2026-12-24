package conf

import (
	"crypto/tls"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

type KCP struct {
	Mode         string `yaml:"mode"`
	NoDelay      int    `yaml:"nodelay"`
	Interval     int    `yaml:"interval"`
	Resend       int    `yaml:"resend"`
	NoCongestion int    `yaml:"nocongestion"`
	WDelay       bool   `yaml:"wdelay"`
	AckNoDelay   bool   `yaml:"acknodelay"`

	MTU    int `yaml:"mtu"`
	Rcvwnd int `yaml:"rcvwnd"`
	Sndwnd int `yaml:"sndwnd"`
	// AutoWndMbps > 0 enables adaptive window sizing toward this per-session
	// throughput target (window = target*minRTT/MTU, bounded by AutoWndMax).
	AutoWndMbps int `yaml:"autownd_mbps"`
	AutoWndMax  int `yaml:"autownd_max"`
	// AdaptiveSndwnd keeps the send window below sndwnd while the round trip
	// time shows that the link cannot carry more.
	AdaptiveSndwnd bool `yaml:"adaptive_sndwnd"`
	// ReplayGuard (server) rejects sessions whose random KCP conv ID was already seen in the
	// last hour, defeating replay of captured sessions. Wire-compatible; opt-in.
	ReplayGuard bool `yaml:"replay_guard"`
	Dshard      int  `yaml:"dshard"`
	Pshard      int  `yaml:"pshard"`

	Block_  string `yaml:"block"`
	Key     string `yaml:"key"`
	KeyFile string `yaml:"key_file"` // read at load; preferred over inline key

	Smuxbuf   int `yaml:"smuxbuf"`
	Streambuf int `yaml:"streambuf"`

	Smuxkalive_   int `yaml:"smuxkalive"`
	Smuxktimeout_ int `yaml:"smuxktimeout"`

	Smuxkalive   time.Duration  `yaml:"-"`
	Smuxktimeout time.Duration  `yaml:"-"`
	Block        kcp.BlockCrypt `yaml:"-"`
	// TLS is built from transport.tls during validation; nil = off.
	TLS *tls.Config `yaml:"-"`
}

func (k *KCP) setDefaults(role string) {
	if k.Mode == "" {
		k.Mode = "fast"
	}
	if k.MTU == 0 {
		k.MTU = 1350
	}

	if k.Rcvwnd == 0 {
		if role == "server" {
			k.Rcvwnd = 1024
		} else {
			k.Rcvwnd = 1024
		}
	}
	if k.Sndwnd == 0 {
		if role == "server" {
			k.Sndwnd = 1024
		} else {
			// 512 capped upload at ~62 Mbit/s at 93 ms RTT (window x MTU / RTT);
			// 1024 measured 70.6 vs 42.9 Mbit/s at 100 ms (docs/bench/2026-12-08/final3.jsonl).
			k.Sndwnd = 1024
		}
	}

	// if k.Dshard == 0 {
	// 	k.Dshard = 10
	// }
	// if k.Pshard == 0 {
	// 	k.Pshard = 3
	// }

	if k.AutoWndMbps > 0 && k.AutoWndMax == 0 {
		k.AutoWndMax = 4096
	}

	if k.Block_ == "" {
		k.Block_ = "aes"
	}

	if k.Smuxbuf == 0 {
		k.Smuxbuf = 4 * 1024 * 1024
	}
	if k.Streambuf == 0 {
		k.Streambuf = 2 * 1024 * 1024
	}

	if k.Smuxkalive_ == 0 {
		k.Smuxkalive_ = 2
	}
	if k.Smuxktimeout_ == 0 {
		// On a slow, lossy link a full send window can queue for more than 10 s
		// (1024 segments at 1 Mbit/s); 8 s used to kill such live sessions.
		k.Smuxktimeout_ = 30
	}
}

func (k *KCP) validate() []error {
	var errors []error

	validModes := []string{"normal", "fast", "fast2", "fast3", "manual"}
	if !slices.Contains(validModes, k.Mode) {
		errors = append(errors, fmt.Errorf("KCP mode must be one of: %v", validModes))
	}

	if k.MTU < 50 || k.MTU > 1500 {
		errors = append(errors, fmt.Errorf("KCP MTU must be between 50-1500 bytes"))
	}

	if k.Rcvwnd < 1 || k.Rcvwnd > 32768 {
		errors = append(errors, fmt.Errorf("KCP rcvwnd must be between 1-32768"))
	}
	if k.Sndwnd < 1 || k.Sndwnd > 32768 {
		errors = append(errors, fmt.Errorf("KCP sndwnd must be between 1-32768"))
	}

	if k.AutoWndMbps < 0 || k.AutoWndMbps > 10000 {
		errors = append(errors, fmt.Errorf("KCP autownd_mbps must be 0-10000"))
	}
	if k.AutoWndMax < 0 || k.AutoWndMax > 32768 {
		errors = append(errors, fmt.Errorf("KCP autownd_max must be 0-32768"))
	}

	validBlocks := []string{"aes", "aes-128", "aes-128-gcm", "aes-192", "salsa20", "blowfish", "twofish", "cast5", "3des", "tea", "xtea", "xor", "sm4", "none", "null"}
	if !slices.Contains(validBlocks, k.Block_) {
		errors = append(errors, fmt.Errorf("KCP encryption block must be one of: %v", validBlocks))
	}
	if k.Key != "" && k.KeyFile != "" {
		errors = append(errors, fmt.Errorf("set only one of KCP key or key_file"))
	}
	if k.KeyFile != "" {
		b, err := os.ReadFile(k.KeyFile)
		if err != nil {
			errors = append(errors, fmt.Errorf("KCP key_file unreadable: %v", err))
		} else {
			k.Key = strings.TrimSpace(string(b))
		}
	}
	if !slices.Contains([]string{"none", "null"}, k.Block_) && len(k.Key) == 0 {
		errors = append(errors, fmt.Errorf("KCP encryption key is required"))
	}
	if k.KeyFile != "" && len(k.Key) < 32 && !slices.Contains([]string{"none", "null"}, k.Block_) {
		errors = append(errors, fmt.Errorf("KCP key_file must contain at least 32 bytes"))
	}
	b, err := newBlock(k.Block_, k.Key)
	if err != nil {
		errors = append(errors, err)
	}
	k.Block = b

	if k.Smuxbuf < 1024 {
		errors = append(errors, fmt.Errorf("KCP smuxbuf must be >= 1024 bytes"))
	}
	if k.Streambuf < 1024 {
		errors = append(errors, fmt.Errorf("KCP streambuf must be >= 1024 bytes"))
	}

	k.Smuxkalive = time.Duration(k.Smuxkalive_) * time.Second
	k.Smuxktimeout = time.Duration(k.Smuxktimeout_) * time.Second

	return errors
}
