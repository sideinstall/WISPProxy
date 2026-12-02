package main

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/sideinstall/WISPProxy/netif"
)

func TestRTCEntry(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	f, err := parse(t, "--out", "pair", "--rtc", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e, err := newRTCEntry(f)
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	// --ice random (the default for the LAN): this run's own state.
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
	f2, _ := parse(t, "--out", "pair", "--rtc", at.String())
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

// A host whose addresses can't be listed (iSH): a socket on 0.0.0.0 (and
// [::] if it binds) and the default route's address in the link, until
// they can be listed.
func TestRTCEntryUnlisted(t *testing.T) {
	route := netip.MustParseAddr("192.0.2.10")
	var listed []netip.Addr
	listErr := errors.New("route ip+net: netlinkrib: invalid argument")
	hostAddrs = func() ([]netip.Addr, error) { return listed, listErr }
	defaultRoute = func() (netip.Addr, error) { return route, nil }
	t.Cleanup(func() { hostAddrs, defaultRoute = netif.Addrs, netif.DefaultRouteIPv4 })

	f, _ := parse(t, "--out", "pair", "--rtc", ":0")
	e, err := newRTCEntry(f)
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	any4 := netip.IPv4Unspecified()
	if !e.socks.Has(any4) || e.port == 0 || e.socks.Port() != e.port {
		t.Errorf("sockets on %v, port %d", e.socks.Addrs(), e.port)
	}
	t.Logf("sockets on %v", e.socks.Addrs()) // :: too, where IPv6 works
	want := []netip.AddrPort{netip.AddrPortFrom(route, uint16(e.port))}
	if got := e.linkAddrs(); !slices.Equal(got, want) {
		t.Errorf("link addresses %v", got)
	}

	// Listed: a socket on each address instead, on the same port.
	loopback := netip.MustParseAddr("127.0.0.1")
	listed, listErr = []netip.Addr{loopback}, nil
	if failed := e.socks.Update(e.localAddrs()); len(failed) > 0 {
		t.Fatal(failed[0])
	}
	if got := e.socks.Addrs(); !slices.Equal(got, []netip.Addr{loopback}) || e.socks.Port() != e.port {
		t.Errorf("sockets on %v, port %d", got, e.socks.Port())
	}
	// None listed: 0.0.0.0 again.
	listed = nil
	if failed := e.socks.Update(e.localAddrs()); len(failed) > 0 && failed[0].Addr.Is4() {
		t.Fatal(failed[0])
	}
	if !e.socks.Has(any4) || e.socks.Has(loopback) {
		t.Errorf("sockets on %v", e.socks.Addrs())
	}
	// No default route: no link.
	defaultRoute = func() (netip.Addr, error) { return netip.Addr{}, errors.New("no route") }
	if got := e.linkAddrs(); len(got) != 0 {
		t.Errorf("link addresses %v", got)
	}
}
