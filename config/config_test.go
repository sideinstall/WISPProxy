package config

// Ported from rust/relay-config/src/lib.rs.

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const example = `
	[access]
	allowed_origins = ["https://Example.org/", "http://localhost:5173"]

	[limits]
	max_streams = 64

	[[allow.tailnet]]
	cidr = "100.101.102.103"
	ports = ["49152-65535"]

	[[allow.internet]]
	hosts = ["gsa.apple.com", "p*-buy.itunes.apple.com", "*.example.net"]
	ports = ["443"]
`

func mustParse(t *testing.T, text string) *Config {
	t.Helper()
	c, err := Parse(text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return c
}

func TestEmptyConfigDeniesEverything(t *testing.T) {
	c := mustParse(t, "")
	if !reflect.DeepEqual(*c, Config{Limits: DefaultLimits()}) {
		t.Errorf("empty config: %+v", c)
	}
	if c.OriginAllowed("https://example.org") || c.TailnetAllowed(ip("100.64.0.1"), 49152) || c.InternetAllowed("gsa.apple.com", 443) {
		t.Error("empty config allowed something")
	}
}

func TestExampleConfig(t *testing.T) {
	c := mustParse(t, example)
	if c.Limits.MaxStreams != 64 || c.Limits.ConnectTimeoutMs != 2000 || c.Limits.MaxNewStreamsPerSecond != 500 {
		t.Errorf("limits: %+v", c.Limits)
	}

	for origin, want := range map[string]bool{
		"https://example.org":     true,
		"https://example.org:443": true,
		"http://localhost:5173":   true,
		"https://evil.example":    false,
		"null":                    false,
		"":                        false,
	} {
		if c.OriginAllowed(origin) != want {
			t.Errorf("origin %q: want %v", origin, want)
		}
	}

	tailnet := []struct {
		ip   string
		port uint16
		want bool
	}{
		{"100.101.102.103", 49152, true},
		{"::ffff:100.101.102.103", 50000, true},
		{"100.101.102.104", 49152, false},
		{"100.101.102.103", 22, false},
	}
	for _, tc := range tailnet {
		if c.TailnetAllowed(ip(tc.ip), tc.port) != tc.want {
			t.Errorf("tailnet %s:%d: want %v", tc.ip, tc.port, tc.want)
		}
	}

	internet := []struct {
		host string
		port uint16
		want bool
	}{
		{"gsa.apple.com", 443, true},
		{"GSA.Apple.com.", 443, true},
		{"p25-buy.itunes.apple.com", 443, true},
		{"a.b.example.net", 443, true},
		{"example.net", 443, false},
		{"gsa.apple.com", 80, false},
		{"gsa.apple.com.evil.example", 443, false},
		{"17.0.0.1", 443, false},
		{"[::1]", 443, false},
	}
	for _, tc := range internet {
		if c.InternetAllowed(tc.host, tc.port) != tc.want {
			t.Errorf("internet %s:%d: want %v", tc.host, tc.port, tc.want)
		}
	}
}

func TestRejectsBadInput(t *testing.T) {
	cases := []struct {
		text string
		kind ErrorKind
	}{
		{"unknown = 1", ErrSyntax},
		{"[access]\nallowed_origins = [\"example.org\"]", ErrOrigin},
		{"[access]\nallowed_origins = [\"https://example.org/path\"]", ErrOrigin},
		{"[[allow.tailnet]]\ncidr = \"100.64.0.0/33\"\nports = [\"1\"]", ErrCidr},
		{"[[allow.tailnet]]\ncidr = \"100.64.0.0/10\"\nports = []", ErrEmptyRule},
		{"[[allow.tailnet]]\ncidr = \"100.64.0.0/10\"\nports = [\"0\"]", ErrPorts},
		{"[[allow.tailnet]]\ncidr = \"100.64.0.0/10\"\nports = [\"9-1\"]", ErrPorts},
		{"[[allow.internet]]\nhosts = [\"*.com\"]\nports = [\"443\"]", ErrHost},
		{"[[allow.internet]]\nhosts = [\"a.*.com\"]\nports = [\"443\"]", ErrHost},
		{"[[allow.internet]]\nhosts = [\"1.2.3.4\"]\nports = [\"443\"]", ErrHost},
		{"[[allow.internet]]\nhosts = []\nports = [\"443\"]", ErrEmptyRule},
		{"templates = [\"no-such-template\"]", ErrUnknownTemplate},

		// Beyond the Rust test list: what serde's deny_unknown_fields and
		// typed fields reject, which this port checks by hand.
		{"Templates = []", ErrSyntax}, // keys are case-sensitive
		{"[Access]\nallowed_origins = []", ErrSyntax},
		{"[access]\nAllowed_Origins = []", ErrSyntax},
		{"[access]\nallowed_origins = \"https://example.org\"", ErrSyntax},
		{"[access]\nextra = 1", ErrSyntax},
		{"[limits]\nmax_streams = \"64\"", ErrSyntax},
		{"[limits]\nmax_streams = -1", ErrSyntax},
		{"[limits]\nmax_streams = 4294967296", ErrSyntax},
		{"[limits]\nmax_streams = 1.5", ErrSyntax},
		{"[limits]\nmax_udp = 1", ErrSyntax},
		{"[allow.udp]\nports = []", ErrSyntax},
		{"[[allow.tailnet]]\nports = [\"1\"]", ErrSyntax},          // missing cidr
		{"[[allow.tailnet]]\ncidr = \"100.64.0.0/10\"", ErrSyntax}, // missing ports
		{"[[allow.tailnet]]\ncidr = \"100.64.0.0/10\"\nports = [443]", ErrSyntax},
		{"[[allow.tailnet]]\ncidr = \"100.64.0.0/10\"\nports = [\"1\"]\nport = [\"2\"]", ErrSyntax},
		{"[[allow.internet]]\nports = [\"443\"]", ErrSyntax},         // missing hosts
		{"[[allow.internet]]\nhosts = [\"example.com\"]", ErrSyntax}, // missing ports
		{"allow = { internet = [{ hosts = [\"a.example.com\"], ports = [\"443\"], Hosts = [] }] }", ErrSyntax},
		{"templates = \"sideinstall\"", ErrSyntax},
		{"not toml", ErrSyntax},
	}
	for _, tc := range cases {
		_, err := Parse(tc.text)
		var cerr *Error
		if !errors.As(err, &cerr) {
			t.Errorf("%q: want error kind %d, got %v", tc.text, tc.kind, err)
			continue
		}
		if cerr.Kind != tc.kind {
			t.Errorf("%q gave %v (kind %d, want %d)", tc.text, err, cerr.Kind, tc.kind)
		}
	}
}

func TestInlineTablesAndOriginNormalization(t *testing.T) {
	c := mustParse(t, `
		allow = { internet = [{ hosts = ["a.example.com"], ports = ["443"] }] }
		[access]
		allowed_origins = [" HTTPS://Example.org:443/ ", "https://example.org", "http://192.168.1.5:5173"]
	`)
	if !c.InternetAllowed("a.example.com", 443) {
		t.Error("inline-table internet rule not applied")
	}
	if want := []string{"https://example.org", "http://192.168.1.5:5173"}; !reflect.DeepEqual(c.AllowedOrigins, want) {
		t.Errorf("origins %v, want %v", c.AllowedOrigins, want)
	}
	if !c.OriginAllowed("http://192.168.1.5:5173") || c.OriginAllowed("http://192.168.1.5") {
		t.Error("LAN origin")
	}
}

func TestEveryBuiltInTemplateLoads(t *testing.T) {
	for _, tmpl := range Templates() {
		c := mustParse(t, fmt.Sprintf("templates = [%q]", tmpl.Name))
		if !reflect.DeepEqual(c.Templates, []string{tmpl.Name}) {
			t.Errorf("%s: templates %v", tmpl.Name, c.Templates)
		}
		if len(c.AllowedOrigins) != 0 {
			t.Errorf("%s: templates must not set origins", tmpl.Name)
		}
		if strings.TrimSpace(tmpl.Description()) == "" {
			t.Errorf("%s: no description", tmpl.Name)
		}
	}
}

func TestMerge(t *testing.T) {
	base := mustParse(t, "[limits]\nmax_streams = 8\n[access]\nallowed_origins = [\"https://a.example\"]")
	extra := mustParse(t, "[access]\nallowed_origins = [\"https://a.example\", \"http://localhost:5173\"]\n[[allow.tailnet]]\ncidr = \"192.168.1.0/24\"\nports = [\"49152-65535\"]")
	base.Merge(extra)
	if base.Limits.MaxStreams != 8 {
		t.Error("merge changed limits")
	}
	if want := []string{"https://a.example", "http://localhost:5173"}; !reflect.DeepEqual(base.AllowedOrigins, want) {
		t.Errorf("origins %v", base.AllowedOrigins)
	}
	if !base.TailnetAllowed(ip("192.168.1.9"), 50891) {
		t.Error("merged rule missing")
	}
	if !strings.Contains(base.Summary(), "allow address 192.168.1.0/24 ports 49152-65535") {
		t.Errorf("summary:\n%s", base.Summary())
	}
}

// Go only: relay-config has no address_allowed yet.
func TestAddressAllowed(t *testing.T) {
	c := mustParse(t, `
		[[allow.tailnet]]
		cidr = "192.168.1.0/24"
		ports = ["62078"]
		[[allow.tailnet]]
		cidr = "100.64.0.0/10"
		ports = ["49152-65535"]
	`)
	for addr, want := range map[string]bool{
		"192.168.1.20":        true, // one allowed port is enough
		"::ffff:192.168.1.20": true,
		"100.101.102.103":     true,
		"192.168.2.20":        false,
		"10.0.0.1":            false,
		"fd7a:115c:a1e0::1":   false,
	} {
		if got := c.AddressAllowed(ip(addr)); got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
	if mustParse(t, "").AddressAllowed(ip("192.168.1.20")) {
		t.Error("empty config allowed an address")
	}
}
