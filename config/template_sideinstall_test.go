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
