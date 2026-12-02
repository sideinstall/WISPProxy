package netif

import (
	"encoding/json"
	"net"
	"net/netip"
	"reflect"
	"testing"
)

// Ported from the pairing helper's src/net.rs tests, IPv4 only.

const lanFlags = net.FlagUp | net.FlagMulticast | net.FlagBroadcast | net.FlagRunning

func TestLANRule(t *testing.T) {
	cases := []struct {
		name    string
		flags   net.Flags
		addrs   []string
		windows bool
		want    bool
	}{
		{"en0", lanFlags, []string{"10.0.0.10"}, false, true},
		{"en0", lanFlags, []string{"fe80::1", "10.0.0.10", "169.254.3.4", "2001:db8::10", "198.51.100.7"}, false, true},
		{"eth0", lanFlags, []string{"::ffff:172.16.0.2"}, false, true},
		// IPv6 only, link-local only, or public only: no private IPv4.
		{"eth0", lanFlags, []string{"2001:db8::10"}, false, false},
		{"eth1", lanFlags, []string{"169.254.3.4"}, false, false},
		{"eth1", lanFlags, []string{"198.51.100.7"}, false, false},
		// Tunnels and virtual bridges.
		{"tailscale0", lanFlags, []string{"100.100.1.1"}, false, false},
		{"utun4", lanFlags, []string{"10.0.0.10"}, false, false},
		{"docker0", lanFlags, []string{"172.17.0.1"}, false, false},
		{"br-0123abcd", lanFlags, []string{"172.18.0.1"}, false, false},
		{"wg0", lanFlags, []string{"10.8.0.1"}, false, false},
		{"tun0", net.FlagUp | net.FlagMulticast | net.FlagPointToPoint, []string{"10.0.0.10"}, false, false},
		{"eth9", net.FlagUp | net.FlagMulticast | net.FlagPointToPoint, []string{"10.0.0.10"}, false, false},
		{"lo0", lanFlags | net.FlagLoopback, []string{"10.0.0.10"}, false, false},
		// No multicast, or down.
		{"eth2", net.FlagUp | net.FlagBroadcast, []string{"10.0.0.2"}, false, false},
		{"eth3", net.FlagMulticast, []string{"10.0.0.3"}, false, false},
		// Windows names.
		{"Wi-Fi", lanFlags, []string{"10.0.0.10"}, true, true},
		{"Local Area Connection", lanFlags, []string{"10.0.0.10"}, true, true},
		{"vEthernet (WSL)", lanFlags, []string{"172.20.0.1"}, true, false},
		// The Unix name rules don't apply on Windows, and the other way round.
		{"Local Area Connection", lanFlags, []string{"10.0.0.10"}, false, false},
	}
	for _, tc := range cases {
		var list []netip.Addr
		for _, a := range tc.addrs {
			list = append(list, netip.MustParseAddr(a))
		}
		if got := isLAN(tc.name, tc.flags, list, tc.windows); got != tc.want {
			t.Errorf("%s %v (windows %v): LAN %v, want %v", tc.name, tc.addrs, tc.windows, got, tc.want)
		}
	}
}

func TestSpotsVirtualWindowsAdapters(t *testing.T) {
	for name, want := range map[string]bool{
		"vEthernet (WSL)":              true,
		"vEthernet (Default Switch)":   true,
		"Tailscale":                    true,
		"VirtualBox Host-Only Network": true,
		"Bluetooth Network Connection": true,
		"Loopback Pseudo-Interface 1":  true,
		"Wi-Fi":                        false,
		"Ethernet":                     false,
		"Ethernet 2":                   false,
	} {
		if got := windowsVirtual(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
}

func TestAddresses(t *testing.T) {
	i := Interface{Name: "en0", Index: 4, LAN: true, Addrs: []netip.Prefix{
		netip.MustParsePrefix("192.0.2.10/24"),
		netip.MustParsePrefix("169.254.3.4/16"),
		netip.MustParsePrefix("2001:db8::10/64"),
		netip.MustParsePrefix("fe80::1/64"),
		netip.MustParsePrefix("198.51.100.7/24"),
	}}
	want := []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.7")}
	if got := i.IPv4(); !reflect.DeepEqual(got, want) {
		t.Errorf("IPv4 %v", got)
	}
	if got := i.String(); got != "en0 (192.0.2.10, 198.51.100.7)" {
		t.Errorf("String %q", got)
	}
	if !i.Has(netip.MustParseAddr("::ffff:192.0.2.10")) || !i.Has(netip.MustParseAddr("fe80::1%en0")) || i.Has(netip.MustParseAddr("192.0.2.11")) {
		t.Error("Has")
	}
	// The INTERFACES packet's JSON.
	b, err := json.Marshal([]Interface{i})
	if err != nil {
		t.Fatal(err)
	}
	const wantJSON = `[{"name":"en0","index":4,"lan":true,"addrs":["192.0.2.10/24","169.254.3.4/16","2001:db8::10/64","fe80::1/64","198.51.100.7/24"]}]`
	if string(b) != wantJSON {
		t.Errorf("JSON %s", b)
	}
	// "arrived" only on the interface a session came in on.
	i.Arrived = true
	b, _ = json.Marshal([]Interface{i})
	if string(b) != wantJSON[:len(wantJSON)-2]+`,"arrived":true}]` {
		t.Errorf("JSON %s", b)
	}
}

func TestListsThisHostsInterfaces(t *testing.T) {
	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range list {
		if i.Name == "" || i.Addrs == nil {
			t.Errorf("%+v", i)
		}
		if i.LAN && len(i.IPv4()) == 0 {
			t.Errorf("LAN interface without IPv4: %+v", i)
		}
	}
	if len(OnlyLAN(list)) > len(list) {
		t.Error("OnlyLAN")
	}
}

func TestListsThisHostsAddresses(t *testing.T) {
	addrs, err := Addrs()
	if err != nil {
		t.Fatal(err)
	}
	loopback := false
	for _, a := range addrs {
		if !a.IsValid() || a.IsUnspecified() || a.Is4In6() {
			t.Errorf("address %v", a)
		}
		if a.Is6() && a.IsLinkLocalUnicast() && a.Zone() == "" {
			t.Errorf("link-local %v without a zone", a)
		}
		if !a.IsLinkLocalUnicast() && a.Zone() != "" {
			t.Errorf("%v has a zone", a)
		}
		loopback = loopback || a == netip.MustParseAddr("127.0.0.1")
	}
	if !loopback {
		t.Errorf("127.0.0.1 not among %v", addrs)
	}
}

func TestDefaultRouteIPv4(t *testing.T) {
	a, err := DefaultRouteIPv4()
	if err != nil {
		t.Skipf("no default route here: %v", err)
	}
	if !a.Is4() || a.IsUnspecified() || a.IsLoopback() || a.Zone() != "" {
		t.Errorf("default route %v", a)
	}
}
