//go:build linux && 386

package server

// iSH (an x86 Linux App on iOS) has no accept4, which Go's Accept uses on
// linux/386: socketcall(SYS_ACCEPT4) and the accept4 system call both fail
// with ENOSYS. Plain accept, socketcall(SYS_ACCEPT), works there.

import (
	"errors"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// sysAccept is socketcall's SYS_ACCEPT.
const sysAccept = 5

// plainAcceptLogged: the fallback was logged, once for the process.
var plainAcceptLogged sync.Once

// WrapListener returns ln with an Accept that falls back to plain accept
// for good once accept4 fails with ENOSYS (iSH), and logs that once.
// Listeners other than *net.TCPListener are returned as they are.
func WrapListener(ln net.Listener, logf func(format string, args ...any)) net.Listener {
	tcp, ok := ln.(*net.TCPListener)
	if !ok {
		return ln
	}
	return &acceptListener{Listener: ln, tcp: tcp, logf: logf}
}

// acceptListener is a TCP listener that may accept with plain accept.
type acceptListener struct {
	net.Listener // tcp, or in tests one that fails like iSH
	tcp          *net.TCPListener
	logf         func(format string, args ...any)
	plain        atomic.Bool
}

func (l *acceptListener) Accept() (net.Conn, error) {
	if !l.plain.Load() {
		c, err := l.Listener.Accept()
		if !errors.Is(err, syscall.ENOSYS) {
			return c, err
		}
		l.plain.Store(true)
		plainAcceptLogged.Do(func() {
			l.logf("accept4 isn't implemented on this system (iSH?): accepting TCP connections with plain accept")
		})
	}
	return l.acceptPlain()
}

// acceptPlain accepts one connection with socketcall(SYS_ACCEPT), waiting
// on the poller while none is pending (the listener is non-blocking).
func (l *acceptListener) acceptPlain() (net.Conn, error) {
	rc, err := l.tcp.SyscallConn()
	if err != nil {
		return nil, err
	}
	nfd, errno := -1, syscall.Errno(0)
	err = rc.Read(func(fd uintptr) bool {
		var sa syscall.RawSockaddrAny // 112 bytes
		n := uint32(syscall.SizeofSockaddrAny)
		args := [3]uintptr{fd, uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&n))}
		for {
			// The new descriptor isn't close-on-exec yet: no fork meanwhile.
			syscall.ForkLock.RLock()
			r, _, e := syscall.Syscall(syscall.SYS_SOCKETCALL, sysAccept, uintptr(unsafe.Pointer(&args)), 0)
			if e == 0 {
				syscall.CloseOnExec(int(r))
			}
			syscall.ForkLock.RUnlock()
			runtime.KeepAlive(&sa)
			runtime.KeepAlive(&n)
			switch e {
			case syscall.EINTR, syscall.ECONNABORTED:
				continue // as Go's own accept does
			case syscall.EAGAIN:
				return false // none pending: wait
			}
			nfd, errno = int(r), e
			return true
		}
	})
	if err != nil {
		return nil, err // closed, or a deadline
	}
	if errno != 0 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Addr: l.Addr(), Err: os.NewSyscallError("accept", errno)}
	}
	// FileConn dups the descriptor, non-blocking and close-on-exec, and
	// reads its addresses; the original is closed.
	f := os.NewFile(uintptr(nfd), "accepted")
	c, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	return c, nil
}
