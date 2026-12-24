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

	"paqet/internal/secretfile"
)

const (
	ConfigFile = "client.yaml"
	keyFile    = "kcp.key"
	tokenFile  = "account.token"
	socketFile = "control.sock"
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
	Ctl    *control  `yaml:"control,omitempty"`
}
type control struct {
	Socket string `yaml:"socket"`
	UID    int    `yaml:"uid,omitempty"`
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
	Auto      bool     `yaml:"auto_detect,omitempty"`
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
	ExpiresAt string `yaml:"expires_at,omitempty"`
}
type security struct {
	Strict bool `yaml:"strict"`
}

// Options says how an import is written.
type Options struct {
	Force bool
	// Store keeps the secrets; empty means the default of the system.
	Store secretfile.Store
	// AutoDetect lets the client follow the computer to other networks. Use it
	// only if the uplink was detected and not given by the user.
	AutoDetect bool
}

// maxSocketPath is the shortest limit of the supported systems (macOS: 104
// bytes with the final zero).
const maxSocketPath = 103

// render returns client.yaml for secrets stored in dir (absolute).
func render(p *Profile, u Uplink, dir string, auto bool) ([]byte, error) {
	na := &netAddr{Addr: netip.AddrPortFrom(u.Addr, 0).String(), RouterMAC: u.RouterMAC.String()}
	c := config{
		Role: "client", Log: logConf{"info"}, SOCKS5: []socks{{socksAddr}},
		Net:    network{Interface: u.Interface, GUID: u.GUID, Auto: auto && u.Addr.Is4()},
		Server: server{p.Server.Addr},
		Trans: transport{
			Protocol: p.Transport.Protocol, Conn: p.Transport.Conn, ConnectAck: true,
			TLS: tlsConf{true, p.Server.TLSSPKISHA256},
			KCP: kcpConf{p.Transport.Mode, p.Transport.MTU, p.Transport.Block, filepath.Join(dir, keyFile), int(KeepaliveTimeout / time.Second)},
		},
		Acct: account{ID: p.Account.ID, TokenFile: filepath.Join(dir, tokenFile)},
		Exit: p.Exit, Sec: security{true},
	}
	if p.ExpiresAt != nil {
		c.Acct.ExpiresAt = *p.ExpiresAt
	}
	// Without the socket the client works, but "paqet status" does not.
	if s := filepath.Join(dir, socketFile); len(s) <= maxSocketPath {
		c.Ctl = &control{Socket: s, UID: max(0, os.Getuid())} // the client may run as root; its status is for the importing user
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
func Install(p *Profile, u Uplink, dir string, o Options) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	yml, err := render(p, u, dir, o.AutoDetect)
	if err != nil {
		return "", err
	}
	_, statErr := os.Stat(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if errors.Is(statErr, fs.ErrNotExist) || o.Force { // the rights of a directory that was there before are changed only on request
		if err := secretfile.Restrict(dir); err != nil {
			return "", fmt.Errorf("cannot restrict %s to the current user: %w", dir, err)
		}
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s is accessible to other users (mode %04o): use a new directory or chmod 700 it", dir, fi.Mode().Perm())
	}
	type file struct {
		name   string
		data   []byte
		secret string
	}
	files := []file{ // the configuration comes last: it only appears once its secrets exist
		{name: keyFile, secret: p.Transport.Key},
		{name: tokenFile, secret: p.Account.Token},
		{name: ConfigFile, data: yml},
	}
	for _, f := range files {
		switch fi, err := os.Lstat(filepath.Join(dir, f.name)); {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return "", err
		case !o.Force:
			return "", fmt.Errorf("%s already exists: use --force to replace it", filepath.Join(dir, f.name))
		case !fi.Mode().IsRegular():
			return "", fmt.Errorf("%s is not a regular file", filepath.Join(dir, f.name))
		}
	}
	store := o.Store
	if store == "" {
		store = secretfile.Default
	}
	for i, f := range files {
		if f.secret == "" {
			continue
		}
		if files[i].data, err = secretfile.Seal(store, filepath.Join(dir, f.name), f.secret); err != nil {
			return "", err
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

// Remove deletes what Install wrote, including secrets kept outside dir. The
// directory goes too if nothing else is in it.
func Remove(dir string) error {
	var errs []error
	for _, n := range []string{keyFile, tokenFile} {
		errs = append(errs, secretfile.Remove(filepath.Join(dir, n)))
	}
	for _, n := range []string{ConfigFile, socketFile} {
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if es, err := os.ReadDir(dir); err == nil && len(es) == 0 {
		errs = append(errs, os.Remove(dir))
	}
	return errors.Join(errs...)
}
