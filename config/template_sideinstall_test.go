//go:build !no_sideinstall_template

package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Ported from relay-config's sideinstall_template test.
func TestSideinstallTemplate(t *testing.T) {
	c := mustParse(t, "templates = [\"sideinstall\", \"sideinstall\"]\n[access]\nallowed_origins = [\"https://example.org\"]")
	if !reflect.DeepEqual(c.Templates, []string{"sideinstall"}) {
		t.Errorf("templates %v", c.Templates)
	}

	// iPhone pairing and tunnel ports, but not lockdownd or anything low.
	tailnet := []struct {
		ip   string
		port uint16
		want bool
	}{
		{"100.101.102.103", 49152, true},
		{"100.101.102.103", 65535, true},
		{"fd7a:115c:a1e0::1234", 50000, true},
		{"100.101.102.103", 62078, false},
		{"100.101.102.103", 22, false},
		{"192.168.1.23", 49152, false},
	}
	for _, tc := range tailnet {
		if c.TailnetAllowed(ip(tc.ip), tc.port) != tc.want {
			t.Errorf("tailnet %s:%d: want %v", tc.ip, tc.port, tc.want)
		}
	}

	for _, host := range []string{
		"gsa.apple.com",
		"developerservices2.apple.com",
		"apps.mzstatic.com",
		"new.ani.sidestore.io",
		"win.ani.sidestore.io",
	} {
		if !c.InternetAllowed(host, 443) || c.InternetAllowed(host, 80) {
			t.Errorf("%s: want 443 only", host)
		}
	}
	// SideStore's Android-library servers, third-party anisette servers and
	// other Apple hosts need their own rule.
	for _, host := range []string{
		"ani.sidestore.io", "ani.sidestore.app", "ani.sidestore.zip", "ani.846969.xyz",
		"ani.iloader.app", "servers.sidestore.io", "www.apple.com", "example.com",
	} {
		if c.InternetAllowed(host, 443) {
			t.Errorf("%s should not be allowed", host)
		}
	}

	// Pairing on the LAN: a TCP listener on 50890 or a port the system
	// picks, on IPv4 and IPv6; a UDP socket on IPv4 for the announcements.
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
		{"192.168.1.23", 5353, false},
	} {
		if got := c.UDPAllowed(ip(tc.addr), tc.port); got != tc.want {
			t.Errorf("udp %s:%d: %v", tc.addr, tc.port, got)
		}
	}
}

// The embedded copy must match templates/ at the repository root; run
// `go generate ./...` after changing a template.
func TestEmbeddedTemplateIsCurrent(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "templates", "sideinstall.toml"))
	if os.IsNotExist(err) {
		t.Skip("../templates not present")
	}
	if err != nil {
		t.Fatal(err)
	}
	tmpl, ok := Lookup("sideinstall")
	if !ok {
		t.Fatal("sideinstall template not built in")
	}
	if tmpl.Source != string(source) {
		t.Fatal("config/templates/sideinstall.toml differs from templates/sideinstall.toml; run `go generate ./...`")
	}
}
