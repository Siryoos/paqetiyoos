package profile

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"time"

	"github.com/goccy/go-yaml"
)

const (
	ConfigFile = "client.yaml"
	keyFile    = "kcp.key"
	tokenFile  = "account.token"
	socksAddr  = "127.0.0.1:1080"
)

// The subset of the client configuration that an import writes. It is rendered
// by the YAML library only: profile values never reach a string template.
type config struct {
	Role   string    `yaml:"role"`
	Log    logConf   `yaml:"log"`
	SOCKS5 []socks   `yaml:"socks5"`
	Net    network   `yaml:"network"`
	Server server    `yaml:"server"`
	Trans  transport `yaml:"transport"`
	Acct   account   `yaml:"account"`
	Exit   string    `yaml:"exit,omitempty"`
	Sec    security  `yaml:"security"`
}
type logConf struct {
	Level string `yaml:"level"`
}
type socks struct {
	Listen string `yaml:"listen"`
}
type network struct {
	Interface string   `yaml:"interface"`
	GUID      string   `yaml:"guid,omitempty"`
	IPv4      *netAddr `yaml:"ipv4,omitempty"`
	IPv6      *netAddr `yaml:"ipv6,omitempty"`
}
type netAddr struct {
	Addr      string `yaml:"addr"`
	RouterMAC string `yaml:"router_mac"`
}
type server struct {
	Addr string `yaml:"addr"`
}
type transport struct {
	Protocol   string  `yaml:"protocol"`
	Conn       int     `yaml:"conn"`
	ConnectAck bool    `yaml:"connect_ack"`
	TLS        tlsConf `yaml:"tls"`
	KCP        kcpConf `yaml:"kcp"`
}
type tlsConf struct {
	Enabled bool     `yaml:"enabled"`
	Pins    []string `yaml:"server_spki_sha256"`
}
type kcpConf struct {
	Mode         string `yaml:"mode"`
	MTU          int    `yaml:"mtu"`
	Block        string `yaml:"block"`
	KeyFile      string `yaml:"key_file"`
	SmuxKTimeout int    `yaml:"smuxktimeout"`
}
type account struct {
	ID        string `yaml:"id"`
	TokenFile string `yaml:"token_file"`
}
type security struct {
	Strict bool `yaml:"strict"`
}

// render returns client.yaml for secrets stored in dir (absolute).
func render(p *Profile, u Uplink, dir string) ([]byte, error) {
	na := &netAddr{Addr: netip.AddrPortFrom(u.Addr, 0).String(), RouterMAC: u.RouterMAC.String()}
	c := config{
		Role: "client", Log: logConf{"info"}, SOCKS5: []socks{{socksAddr}},
		Net:    network{Interface: u.Interface, GUID: u.GUID},
		Server: server{p.Server.Addr},
		Trans: transport{
			Protocol: p.Transport.Protocol, Conn: p.Transport.Conn, ConnectAck: true,
			TLS: tlsConf{true, p.Server.TLSSPKISHA256},
			KCP: kcpConf{p.Transport.Mode, p.Transport.MTU, p.Transport.Block, filepath.Join(dir, keyFile), int(KeepaliveTimeout / time.Second)},
		},
		Acct: account{p.Account.ID, filepath.Join(dir, tokenFile)},
		Exit: p.Exit, Sec: security{true},
	}
	if u.Addr.Is4() {
		c.Net.IPv4 = na
	} else {
		c.Net.IPv6 = na
	}
	b, err := yaml.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("render client.yaml: %w", err)
	}
	// Whatever the values contain, the file must mean exactly what was put in.
	var back config
	if err := yaml.UnmarshalWithOptions(b, &back, yaml.DisallowUnknownField()); err != nil || !reflect.DeepEqual(c, back) {
		return nil, errors.New("render client.yaml: a value cannot be represented safely")
	}
	return b, nil
}

// Install writes client.yaml and its secret files into dir and returns the path
// of the configuration. Nothing is written unless everything can be.
func Install(p *Profile, u Uplink, dir string, force bool) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	yml, err := render(p, u, dir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s is accessible to other users (mode %04o): use a new directory or chmod 700 it", dir, fi.Mode().Perm())
	}
	files := []struct {
		name string
		data []byte
	}{ // the configuration comes last: it only appears once its secrets exist
		{keyFile, []byte(p.Transport.Key + "\n")},
		{tokenFile, []byte(p.Account.Token + "\n")},
		{ConfigFile, yml},
	}
	for _, f := range files {
		switch fi, err := os.Lstat(filepath.Join(dir, f.name)); {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return "", err
		case !force:
			return "", fmt.Errorf("%s already exists: use --force to replace it", filepath.Join(dir, f.name))
		case !fi.Mode().IsRegular():
			return "", fmt.Errorf("%s is not a regular file", filepath.Join(dir, f.name))
		}
	}
	for _, f := range files {
		if err := replaceFile(dir, f.name, f.data); err != nil {
			return "", err
		}
	}
	return filepath.Join(dir, ConfigFile), nil
}

// replaceFile writes a 0600 file atomically. The rename also drops whatever
// mode or owner a previous file had.
func replaceFile(dir, name string, data []byte) (err error) {
	f, err := os.CreateTemp(dir, "."+name+".*") // created with mode 0600
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}
