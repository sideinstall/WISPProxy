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

// acceptPlain accepts one connection with socketcall(SYS_ACCEPT). A
// listener's RawConn only offers Control (its Read is always EINVAL), so
// the waiting is poll(2) inside Control, half a second at a time: a Close
// waits for it, and the next round sees the listener closed.
func (l *acceptListener) acceptPlain() (net.Conn, error) {
	rc, err := l.tcp.SyscallConn()
	if err != nil {
		return nil, err
	}
	nfd, errno := -1, syscall.Errno(0)
	for {
		err = rc.Control(func(fd uintptr) {
			nfd, errno = plainAccept(fd)
			if errno == syscall.EAGAIN {
				waitReadable(fd, 500)
			}
		})
		if err != nil {
			return nil, err // closed
		}
		switch errno {
		case syscall.EAGAIN, syscall.EINTR, syscall.ECONNABORTED:
			continue // none pending yet, or gone again (as Go's own accept retries)
		}
		break
	}
	if errno != 0 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Addr: l.Addr(), Err: os.NewSyscallError("accept", errno)}
	}
	// FileConn dups the descriptor, non-blocking and close-on-exec, and
	// reads its addresses; the original is closed. It is made blocking
	// first: iOS hands it over non-blocking, as the listener is (Linux
	// doesn't), so os.NewFile would put it on the poller, and iSH's epoll
	// then refuses FileConn's dup of it (EEXIST).
	syscall.SetNonblock(nfd, false)
	f := os.NewFile(uintptr(nfd), "accepted")
	c, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	return c, nil
}

// plainAccept is socketcall(SYS_ACCEPT) on fd. The new descriptor is made
// close-on-exec before any fork can see it.
func plainAccept(fd uintptr) (int, syscall.Errno) {
	var sa syscall.RawSockaddrAny // 112 bytes
	n := uint32(syscall.SizeofSockaddrAny)
	args := [3]uintptr{fd, uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&n))}
	syscall.ForkLock.RLock()
	r, _, e := syscall.Syscall(syscall.SYS_SOCKETCALL, sysAccept, uintptr(unsafe.Pointer(&args)), 0)
	if e == 0 {
		syscall.CloseOnExec(int(r))
	}
	syscall.ForkLock.RUnlock()
	runtime.KeepAlive(&sa)
	runtime.KeepAlive(&n)
	return int(r), e
}

// waitReadable waits up to ms milliseconds for fd to be readable (a
// connection pending), with poll(2).
func waitReadable(fd uintptr, ms int) {
	pfd := struct {
		fd      int32
		events  int16
		revents int16
	}{fd: int32(fd), events: 0x1} // POLLIN
	syscall.Syscall(syscall.SYS_POLL, uintptr(unsafe.Pointer(&pfd)), 1, uintptr(ms))
	runtime.KeepAlive(&pfd)
}
