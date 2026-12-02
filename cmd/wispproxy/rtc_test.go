package main

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestRTCEntry(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	f, err := parse(t, "--pairing", "--rtc", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e, err := newRTCEntry(f)
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	// --pairing without --rtc-state: this run's own state.
	if !e.ephemeral || e.state == nil || e.port == 0 {
		t.Errorf("ephemeral %v, port %d", e.ephemeral, e.port)
	}
	at := netip.AddrPortFrom(loopback, uint16(e.port))
	if got := e.describe(); got != at.String() {
		t.Errorf("describe %q", got)
	}
	if got := e.linkAddrs(); len(got) != 1 || got[0] != at {
		t.Errorf("link addresses %v", got)
	}

	// The port taken: says so.
	f2, _ := parse(t, "--pairing", "--rtc", at.String())
	if _, err := newRTCEntry(f2); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("a taken port: %v", err)
	}

	// No address: a socket on each of this host's, 127.0.0.1 among them,
	// all on one port.
	f3, _ := parse(t, "--rtc", ":0", "--rtc-state", t.TempDir()+"/rtc.json")
	every, err := newRTCEntry(f3)
	if err != nil {
		t.Fatal(err)
	}
	defer every.close()
	if every.ephemeral || !every.socks.Has(loopback) || every.socks.Port() != every.port {
		t.Errorf("sockets on %v, port %d", every.socks.Addrs(), every.port)
	}
	if got := every.describe(); got != fmt.Sprintf(":%d (each address of this host)", every.port) {
		t.Errorf("describe %q", got)
	}
	for _, a := range every.linkAddrs() {
		if !a.Addr().Is4() || a.Port() != uint16(every.port) || !every.socks.Has(a.Addr()) {
			t.Errorf("link address %v", a)
		}
	}
}
