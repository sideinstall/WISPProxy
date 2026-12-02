//go:build linux && 386

package server

import (
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// noAccept4 fails Accept as iSH does.
type noAccept4 struct{ net.Listener }

func (noAccept4) Accept() (net.Conn, error) {
	return nil, &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", syscall.ENOSYS)}
}

// After ENOSYS, connections are accepted with socketcall(SYS_ACCEPT), with
// the right addresses, also when Accept waits for one; logged once.
func TestPlainAccept(t *testing.T) {
	plainAcceptLogged = sync.Once{}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var logged []string
	logf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		logged = append(logged, format)
	}
	w := &acceptListener{Listener: noAccept4{ln}, tcp: ln.(*net.TCPListener), logf: logf}
	acceptOne(t, w)
	if !w.plain.Load() {
		t.Fatal("not in plain accept mode")
	}
	acceptOne(t, w)

	// Accept waiting on the poller for a connection to come.
	done := make(chan error, 1)
	go func() {
		c, err := w.Accept()
		if err == nil {
			c.Close()
		}
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	w.Close()
	if _, err := w.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("accept after close: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(logged) != 1 || !strings.Contains(logged[0], "plain accept") {
		t.Errorf("logged %q", logged)
	}
}
