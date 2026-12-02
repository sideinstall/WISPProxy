//go:build !no_pairing_template

package config

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// The pairing template lets a page pair an iPhone on the LAN and nothing
// else: it connects nowhere.
func TestPairingTemplate(t *testing.T) {
	c := mustParse(t, `templates = ["pairing"]`)
	if !reflect.DeepEqual(c.Templates, []string{"pairing"}) {
		t.Errorf("templates %v", c.Templates)
	}
	if len(c.Tailnet) != 0 || len(c.Internet) != 0 || len(c.AllowedOrigins) != 0 {
		t.Errorf("pairing allows connecting somewhere: %+v %+v %v", c.Tailnet, c.Internet, c.AllowedOrigins)
	}
	for _, tc := range []struct {
		ip   string
		port uint16
	}{
		{"192.168.1.23", 49152}, {"100.101.102.103", 50000}, {"127.0.0.1", 8790}, {"17.253.144.10", 443},
	} {
		if c.TailnetAllowed(ip(tc.ip), tc.port) || c.AddressAllowed(ip(tc.ip)) {
			t.Errorf("%s:%d allowed", tc.ip, tc.port)
		}
	}
	for _, host := range []string{"gsa.apple.com", "apps.mzstatic.com", "example.com"} {
		if c.InternetAllowed(host, 443) {
			t.Errorf("%s allowed", host)
		}
	}

	// A TCP listener for the iPhone on 50890 or a port the system picks,
	// IPv4 and IPv6; an IPv4 UDP socket for the announcements.
	listen := []struct {
		proto string
		addr  string
		port  uint16
		want  bool
	}{
		{ProtoTCP, "0.0.0.0", 0, true},
		{ProtoTCP, "0.0.0.0", 50890, true},
		{ProtoTCP, "::", 0, true},
		{ProtoTCP, "::", 50890, true},
		{ProtoTCP, "192.168.1.10", 50890, true},
		{ProtoTCP, "0.0.0.0", 50891, false},
		{ProtoTCP, "0.0.0.0", 22, false},
		{ProtoUDP, "0.0.0.0", 0, true},
		{ProtoUDP, "0.0.0.0", 5353, false},
		{ProtoUDP, "::", 0, false},
	}
	for _, tc := range listen {
		rules := c.ListenRules(tc.proto, ip(tc.addr), tc.port)
		if (len(rules) > 0) != tc.want {
			t.Errorf("listen %s %s:%d: want %v", tc.proto, tc.addr, tc.port, tc.want)
		}
		for _, r := range rules {
			// From local addresses only.
			if !r.Lets(ip("192.168.1.23")) || !r.Lets(ip("fe80::1")) || r.Lets(ip("17.253.144.10")) || r.Lets(ip("2a00:1450:4001::64")) {
				t.Errorf("listen %s %s:%d: from isn't the local set", tc.proto, tc.addr, tc.port)
			}
		}
	}
	for _, tc := range []struct {
		addr string
		port uint16
		want bool
	}{
		{"224.0.0.251", 5353, true},
		{"ff02::fb", 5353, false},
		{"224.0.0.251", 53, false},
		{"239.255.255.250", 1900, false},
		// Unicast announcements to the iPhone's own address: local ones only.
		{"192.168.1.23", 5353, true},
		{"10.0.0.9", 5353, true},
		{"100.101.102.103", 5353, true},
		{"192.168.1.23", 53, false},
		{"192.168.1.23", 62078, false},
		{"17.253.144.10", 5353, false},
		{"192.0.2.1", 5353, false},
	} {
		if got := c.UDPAllowed(ip(tc.addr), tc.port); got != tc.want {
			t.Errorf("udp %s:%d: %v", tc.addr, tc.port, got)
		}
	}
	if !c.UDPGroupAllowed(netip.MustParseAddr("224.0.0.251")) {
		t.Error("can't join the mDNS group")
	}

	tmpl, _ := Lookup("pairing")
	if d := tmpl.Description(); !strings.HasPrefix(d, "Pairing only") {
		t.Errorf("description %q", d)
	}
}
