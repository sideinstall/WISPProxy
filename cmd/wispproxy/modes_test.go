//go:build !no_pairing_template && !no_sideinstall_template

package main

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/server"
)

func TestOutboundRules(t *testing.T) {
	ip := netip.MustParseAddr
	pair, err := outboundConfig(server.OutboundPair)
	if err != nil {
		t.Fatal(err)
	}
	sign, err := outboundConfig(server.OutboundSign)
	if err != nil {
		t.Fatal(err)
	}
	full, err := outboundConfig(server.OutboundFull)
	if err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []*config.Config{pair, sign, full} {
		// All of them pair: a TCP listener, mDNS to the group and by unicast.
		if len(cfg.ListenRules(config.ProtoTCP, ip("0.0.0.0"), 50890)) == 0 ||
			!cfg.UDPAllowed(ip("224.0.0.251"), 5353) || !cfg.UDPAllowed(ip("192.168.1.23"), 5353) {
			t.Errorf("pairing rules missing:\n%s", cfg.Summary())
		}
	}
	// pair connects nowhere.
	if pair.TailnetAllowed(ip("10.7.0.1"), 49152) || pair.InternetAllowed("gsa.apple.com", 443) {
		t.Error("--out pair connects")
	}
	// sign: this device through LocalDevVPN, an iPhone on the LAN or the
	// tailnet, on the device's ports only; Apple's hosts on 443.
	for _, tc := range []struct {
		addr string
		port uint16
		want bool
	}{
		{"10.7.0.1", 49152, true},
		{"192.168.1.23", 49152, true},
		{"10.1.2.3", 65535, true},
		{"172.20.0.5", 50000, true},
		{"100.101.102.103", 49152, true},
		{"192.168.1.23", 62078, false},
		{"192.168.1.23", 443, false},
		{"192.168.1.23", 49151, false},
		{"203.0.113.7", 49152, false},
	} {
		if got := sign.TailnetAllowed(ip(tc.addr), tc.port); got != tc.want {
			t.Errorf("sign %s:%d = %v", tc.addr, tc.port, got)
		}
	}
	if !sign.InternetAllowed("gsa.apple.com", 443) || sign.InternetAllowed("example.com", 443) || sign.AllowAll {
		t.Error("sign's hosts")
	}
	// full: anything.
	if !full.AllowAll || !full.TailnetAllowed(ip("192.168.1.23"), 62078) || !full.InternetAllowed("example.com", 80) {
		t.Error("full allows less than everything")
	}
	if _, err := outboundConfig("custom"); err == nil {
		t.Error("custom from outboundConfig")
	}
}

func TestInbound(t *testing.T) {
	ip := netip.MustParseAddr
	for text, label := range map[string]string{
		"self": server.InboundSelf, "lan": server.InboundLAN, "192.0.2.0/24": server.InboundCustom,
		"self,192.0.2.9": server.InboundCustom, "lan, self": server.InboundCustom,
	} {
		r, err := parseRTCFrom(text)
		if err != nil || r.label() != label {
			t.Errorf("%q: %q %v", text, r.label(), err)
		}
	}
	for _, bad := range []string{"", "local", "everyone", "192.0.2.0/33"} {
		if _, err := parseRTCFrom(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	self, _ := parseRTCFrom("self")
	host := ip("192.168.1.23")
	isSelf := func(a netip.Addr) bool { return a == host || a.IsLoopback() || a == loopAddr }
	for addr, want := range map[string]bool{"192.168.1.23": true, "127.0.0.1": true, "10.7.0.1": true, "192.168.1.24": false} {
		if got := self.allows(ip(addr), isSelf); got != want {
			t.Errorf("self allows %s = %v", addr, got)
		}
	}
	lan, _ := parseRTCFrom("lan")
	if !lan.allows(ip("192.168.1.24"), isSelf) || lan.allows(ip("203.0.113.7"), isSelf) {
		t.Error("lan")
	}
	// Listeners: lan is the rules' own default; the others narrow it.
	if listenFrom(lan) != nil || listenFrom(self) == nil {
		t.Error("listenFrom")
	}
	if !listenFrom(self)(ip("127.0.0.1")) || listenFrom(self)(ip("203.0.113.7")) {
		t.Error("listenFrom(self)")
	}
}

func TestNamedDefaults(t *testing.T) {
	for name, want := range map[string]string{
		`C:\Users\a\Downloads\wispproxy-lite-windows-x86_64.exe`:          "",
		`C:\Users\a\Downloads\wispproxy-lite-windows-x86_64-pair.exe`:     "--out pair",
		`C:\Users\a\Downloads\wispproxy-lite-windows-x86_64-pair (1).exe`: "--out pair",
		"/usr/local/bin/wispproxy-self":                                   "--in self",
		"wispproxy-pair-self":                                             "--out pair --in self",
	} {
		if got := strings.Join(namedDefaults(name), " "); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// The host's own networks are local, and sign dials them on the device's
// ports: a campus Wi-Fi with public addresses.
func TestHostSubnets(t *testing.T) {
	defer config.SetHostSubnets(nil)
	ip := netip.MustParseAddr
	config.SetHostSubnets([]netip.Prefix{netip.MustParsePrefix("203.0.113.10/24"), netip.MustParsePrefix("127.0.0.1/8"),
		netip.MustParsePrefix("198.51.100.1/4")})
	if !config.IsLocalAddress(ip("203.0.113.77")) || config.IsLocalAddress(ip("198.51.100.7")) {
		t.Error("host subnets: a /24 is local, a /4 isn't kept")
	}
	sign, err := outboundConfig(server.OutboundSign)
	if err != nil {
		t.Fatal(err)
	}
	if !sign.TailnetAllowed(ip("203.0.113.77"), 49152) || sign.TailnetAllowed(ip("203.0.113.77"), 443) ||
		sign.TailnetAllowed(ip("203.0.113.77"), 62078) || sign.TailnetAllowed(ip("192.0.2.7"), 49152) {
		t.Error("sign on the host's networks")
	}
	pair, _ := outboundConfig(server.OutboundPair)
	if pair.TailnetAllowed(ip("203.0.113.77"), 49152) || !pair.UDPAllowed(ip("203.0.113.77"), 5353) {
		t.Error("pair: no dialing, but mDNS to the host's network")
	}
	lan, _ := parseRTCFrom("lan")
	if !lan.allows(ip("203.0.113.77"), func(netip.Addr) bool { return false }) {
		t.Error("--in lan and the host's networks")
	}
}
