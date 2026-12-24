//go:build !windows

package diag

// PacketLibrary reports a missing packet capture library.
func PacketLibrary() error { return nil } // linked into the program, or part of macOS
