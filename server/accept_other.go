//go:build !(linux && 386)

package server

import "net"

// WrapListener returns ln: only on linux/386 does a TCP listener need
// another Accept, where accept4 is missing (iSH; accept_linux_386.go).
func WrapListener(ln net.Listener, logf func(format string, args ...any)) net.Listener {
	return ln
}
