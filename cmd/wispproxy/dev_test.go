//go:build !no_sideinstall_template

package main

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/sideinstall/WISPProxy/config"
)

// The --dev preset carries the template's rules for pairing: a TCP
// listener on 50890 or a port the system picks, and mDNS announcements.
func TestDevPresetHasPairingRules(t *testing.T) {
	cfg, text, err := devPreset()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, `templates = ["sideinstall"]`) {
		t.Errorf("preset:\n%s", text)
	}
	for _, tc := range []struct {
		proto string
		addr  string
		port  uint16
	}{
		{config.ProtoTCP, "0.0.0.0", 50890},
		{config.ProtoTCP, "::", 0},
		{config.ProtoUDP, "0.0.0.0", 0},
	} {
		if len(cfg.ListenRules(tc.proto, netip.MustParseAddr(tc.addr), tc.port)) == 0 {
			t.Errorf("no allow.listen rule for %s %s:%d", tc.proto, tc.addr, tc.port)
		}
	}
	if !cfg.UDPAllowed(netip.MustParseAddr("224.0.0.251"), 5353) {
		t.Error("no allow.udp rule for the mDNS group")
	}
	// And by unicast to a local address: the iPhone's own.
	if !cfg.UDPAllowed(netip.MustParseAddr("192.168.1.23"), 5353) || cfg.UDPAllowed(netip.MustParseAddr("17.253.144.10"), 5353) {
		t.Error("allow.udp to local addresses on 5353")
	}
	// IPv4 only: the template's UDP sockets bind IPv4.
	if cfg.UDPAllowed(netip.MustParseAddr("ff02::fb"), 5353) {
		t.Error("allow.udp covers ff02::fb, which no allowed socket can reach")
	}
	summary := cfg.Summary()
	if !strings.Contains(summary, "allow listen tcp on 0.0.0.0/0 ports 0, 50890 from local addresses") ||
		!strings.Contains(summary, "allow udp to local addresses ports 5353") {
		t.Errorf("summary:\n%s", summary)
	}
}
