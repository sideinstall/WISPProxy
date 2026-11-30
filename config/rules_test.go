package config

// Ported from rust/relay-config/src/rules.rs.

import (
	"net/netip"
	"testing"
)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestPorts(t *testing.T) {
	if r, err := ParsePortRange("443"); err != nil || r != (PortRange{443, 443}) {
		t.Fatalf("443: %v %v", r, err)
	}
	if r, err := ParsePortRange(" 49152 - 65535 "); err != nil || r.String() != "49152-65535" {
		t.Fatalf("range: %v %v", r, err)
	}
	for _, bad := range []string{"", "0", "65536", "10-", "-10", "b", "9-1"} {
		if _, err := ParsePortRange(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestCidrs(t *testing.T) {
	net, err := ParseCidr("100.64.0.0/10")
	if err != nil {
		t.Fatal(err)
	}
	if !net.Contains(ip("100.127.255.255")) || net.Contains(ip("100.128.0.0")) || net.Contains(ip("fd7a:115c:a1e0::1")) {
		t.Error("100.64.0.0/10 membership")
	}
	// Host bits are dropped.
	if c, _ := ParseCidr("10.1.2.3/8"); c.String() != "10.0.0.0/8" {
		t.Errorf("masked: %v", c)
	}
	v6, err := ParseCidr("fd7a:115c:a1e0::/48")
	if err != nil {
		t.Fatal(err)
	}
	if !v6.Contains(ip("fd7a:115c:a1e0:ab12::1")) || v6.Contains(ip("fd7a:115c:a1e1::1")) {
		t.Error("fd7a:115c:a1e0::/48 membership")
	}
	if all, _ := ParseCidr("0.0.0.0/0"); !all.Contains(ip("8.8.8.8")) {
		t.Error("0.0.0.0/0")
	}
	for _, bad := range []string{"", "100.64.0.0/33", "::/129", "example.com/8", "1.2.3.4/x", "fe80::1%en0", "010.0.0.1"} {
		if _, err := ParseCidr(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestHostPatterns(t *testing.T) {
	p, err := ParseHostPattern("p*-buy.itunes.apple.com")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"p25-buy.itunes.apple.com":   true,
		"p-buy.itunes.apple.com":     true,
		"p25.x-buy.itunes.apple.com": false,
	} {
		if p.Matches(host) != want {
			t.Errorf("%s: want %v", host, want)
		}
	}
	any, err := ParseHostPattern("*.Example.com.")
	if err != nil {
		t.Fatal(err)
	}
	if any.String() != "*.example.com" {
		t.Errorf("display %q", any.String())
	}
	for host, want := range map[string]bool{
		"a.example.com":   true,
		"a.b.example.com": true,
		"example.com":     false,
		"badexample.com":  false,
	} {
		if any.Matches(host) != want {
			t.Errorf("%s: want %v", host, want)
		}
	}
	for _, bad := range []string{"com", "*.com", "a.*.com", "**.example.com", "a_b.example.com", "1.2.3.4", "[::1]"} {
		if _, err := ParseHostPattern(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestPublicAddresses(t *testing.T) {
	for _, public := range []string{"17.253.144.10", "8.8.8.8", "2620:149:a44::1", "64:ff9b::808:808"} {
		if !IsPublicAddress(ip(public)) {
			t.Errorf("%s should be public", public)
		}
	}
	for _, private := range []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.1.1", "100.100.100.100",
		"0.0.0.0", "255.255.255.255", "224.0.0.1", "198.18.0.1", "::1", "::", "fe80::1",
		"fd7a:115c:a1e0::1", "ff02::1", "2001:db8::1", "::ffff:127.0.0.1", "64:ff9b::a00:1",
		// Beyond the Rust test list: the remaining ranges public_v4 rules out.
		"172.31.255.255", "192.0.2.1", "198.51.100.1", "203.0.113.1", "192.0.0.8", "198.19.255.255", "240.0.0.1",
	} {
		if IsPublicAddress(ip(private)) {
			t.Errorf("%s should not be public", private)
		}
	}
	for _, public := range []string{"172.32.0.1", "100.128.0.1", "198.20.0.1", "223.255.255.255"} {
		if !IsPublicAddress(ip(public)) {
			t.Errorf("%s should be public", public)
		}
	}
}
