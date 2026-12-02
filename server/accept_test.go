package server

import (
	"errors"
	"io"
	"net"
	"testing"
)

// acceptOne dials ln, accepts that connection, and checks its addresses
// and that data flows both ways.
func acceptOne(t *testing.T, ln net.Listener) {
	t.Helper()
	type accepted struct {
		c   net.Conn
		err error
	}
	got := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		got <- accepted{c, err}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	a := <-got
	if a.err != nil {
		t.Fatal(a.err)
	}
	defer a.c.Close()
	if a.c.RemoteAddr().String() != client.LocalAddr().String() || a.c.LocalAddr().String() != client.RemoteAddr().String() {
		t.Errorf("accepted %s -> %s, dialed %s -> %s", a.c.RemoteAddr(), a.c.LocalAddr(), client.LocalAddr(), client.RemoteAddr())
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(a.c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("read %q %v", buf, err)
	}
	if _, err := a.c.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("read %q %v", buf, err)
	}
}

// Where accept4 works, WrapListener's listener accepts as ln does.
func TestWrapListener(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := WrapListener(ln, testLogf(t))
	if w.Addr().String() != ln.Addr().String() {
		t.Errorf("address %s", w.Addr())
	}
	acceptOne(t, w)
	acceptOne(t, w)
	w.Close()
	if _, err := w.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("accept after close: %v", err)
	}

	// Other listeners are left alone.
	other := otherListener{}
	if WrapListener(other, testLogf(t)) != net.Listener(other) {
		t.Error("wrapped a listener that isn't a TCP one")
	}
}

type otherListener struct{ net.Listener }
