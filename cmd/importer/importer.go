// Package importer implements `paqet import`.
package importer

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/spf13/cobra"

	"paqet/internal/profile"
	"paqet/internal/secretfile"
)

const windowsHelp = `pass these four values instead:

  --interface    alias, at most 15 characters:  Get-NetAdapter | Select Name,InterfaceGuid
  --address      its IPv4 address:              Get-NetIPAddress -InterfaceAlias <alias> -AddressFamily IPv4
  --gateway-mac  MAC address of the gateway:    Get-NetNeighbor -IPAddress (Get-NetRoute -DestinationPrefix 0.0.0.0/0).NextHop
  --guid         \Device\NPF_ followed by the InterfaceGuid, e.g. \Device\NPF_{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`

type options struct {
	dir, iface, addr, mac, guid string
	store                       string
	force                       bool
}

// Cmd is the import command.
var Cmd = newCmd(runtime.GOOS, profile.NewDetector())

func newCmd(goos string, d *profile.Detector) *cobra.Command {
	var o options
	c := &cobra.Command{
		Use:   "import <profile.json|->",
		Short: "Create a client configuration from a paqet profile",
		Long: `Reads a profile issued by the service (a file, or - for standard input), detects
the network interface, its address and the gateway MAC, and writes client.yaml and
its secret files (mode 0600) to a private directory.

The profile is a credential. Delete it after the import.`,
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true, // main prints it
		RunE: func(cmd *cobra.Command, args []string) error {
			return run(cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr(), goos, d, args[0], o)
		},
	}
	f := c.Flags()
	f.StringVar(&o.dir, "dir", "", "directory for client.yaml and the secret files (created with mode 0700)")
	f.StringVar(&o.iface, "interface", "", "network interface to use instead of the detected one")
	f.StringVar(&o.addr, "address", "", "local IP address; with --interface and --gateway-mac nothing is detected")
	f.StringVar(&o.mac, "gateway-mac", "", "MAC address of the gateway")
	f.StringVar(&o.guid, "guid", "", "Npcap device name (Windows only)")
	f.StringVar(&o.store, "secret-store", "", "where the secrets are kept: file, dpapi (Windows, the default there) or keychain (macOS, needs sudo)")
	f.BoolVar(&o.force, "force", false, "replace an existing configuration")
	_ = c.MarkFlagRequired("dir")
	return c
}

func run(stdin io.Reader, stdout, stderr io.Writer, goos string, d *profile.Detector, src string, o options) error {
	in := stdin
	if src != "-" {
		f, err := os.Open(src)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	p, err := profile.Parse(in)
	if err != nil {
		return err
	}
	server, err := d.ResolveServer(p.Server.Addr)
	if err != nil {
		return err
	}
	var u profile.Uplink
	auto := false
	switch {
	case o.iface != "" && o.addr != "" && o.mac != "" && (goos != "windows" || o.guid != ""):
		u, err = profile.Manual(goos, server, o.iface, o.addr, o.mac, o.guid)
	case o.addr != "" || o.mac != "" || o.guid != "":
		err = errors.New("--address and --gateway-mac must be given together with --interface")
	default:
		u, err = d.Detect(server, o.iface)
		auto = o.iface == ""
		if err != nil && goos == "windows" {
			err = fmt.Errorf("%w\n\n%s", err, windowsHelp)
		}
	}
	if err != nil {
		return err
	}
	path, err := profile.Install(p, u, o.dir, profile.Options{Force: o.force, Store: secretfile.Store(o.store), AutoDetect: auto})
	if err != nil {
		return err
	}
	if p.Expired(time.Now()) {
		fmt.Fprintln(stderr, "warning: the profile says that the account has expired")
	}
	fmt.Fprintf(stdout, "wrote %s\ninterface %s, address %s, gateway %s\n", path, u.Interface, u.Addr, u.RouterMAC)
	if auto {
		fmt.Fprintln(stdout, "the client looks these up again when the network changes")
	}
	fmt.Fprintf(stdout, "start: paqet run -c %q (needs raw socket privileges)\n", path)
	if src != "-" {
		fmt.Fprintf(stdout, "delete %q: it contains the account secret\n", src)
	}
	return nil
}

// ForgetCmd removes an imported configuration and its secrets.
var ForgetCmd = newForgetCmd()

func newForgetCmd() *cobra.Command {
	var dir string
	c := &cobra.Command{
		Use:           "forget",
		Short:         "Delete an imported configuration and its secrets",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := profile.Remove(dir); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "removed the configuration in %s\n", dir)
			return nil
		},
	}
	c.Flags().StringVar(&dir, "dir", "", "directory that was given to the import")
	_ = c.MarkFlagRequired("dir")
	return c
}
