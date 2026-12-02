//go:build !windows

package rtc

import "syscall"

var errAddrInUse error = syscall.EADDRINUSE
