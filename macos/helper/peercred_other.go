//go:build !darwin

package main

import "net"

// Non-macOS builds exist only for tests; the helper itself is macOS-only.
func peerUID(c net.Conn) (int, bool) { return 0, true }
