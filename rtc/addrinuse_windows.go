package rtc

import "syscall"

// errAddrInUse is WSAEADDRINUSE.
var errAddrInUse error = syscall.Errno(10048)
