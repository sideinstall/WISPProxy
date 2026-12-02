package config

// Ported from rust/relay-config/src/lib.rs.

import (
	"errors"
	"fmt"
	"net/netip"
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
		{"[allow.udp]\nports = []", ErrSyntax},                     // a table, not an array of tables
		{"[[allow.tailnet]]\nports = [\"1\"]", ErrSyntax},          // missing cidr
		{"[[allow.tailnet]]\ncidr = \"100.64.0.0/10\"", ErrSyntax}, // missing ports
		{"[[allow.tailnet]]\ncidr = \"100.64.0.0/10\"\nports = [443]", ErrSyntax},
		{"[[allow.tailnet]]\ncidr = \"100.64.0.0/10\"\nports = [\"1\"]\nport = [\"2\"]", ErrSyntax},
		{"[[allow.internet]]\nports = [\"443\"]", ErrSyntax},         // missing hosts
		{"[[allow.internet]]\nhosts = [\"example.com\"]", ErrSyntax}, // missing ports
		{"allow = { internet = [{ hosts = [\"a.example.com\"], ports = [\"443\"], Hosts = [] }] }", ErrSyntax},
		{"templates = \"sideinstall\"", ErrSyntax},
		{"not toml", ErrSyntax},

		// allow.listen and allow.udp.
		{"[[allow.listen]]\naddress = \"0.0.0.0/0\"\nports = [\"0\"]\nprotocols = [\"sctp\"]", ErrProtocol},
		{"[[allow.listen]]\naddress = \"0.0.0.0/0\"\nports = [\"0\"]\nprotocols = [\"TCP\"]", ErrProtocol},
		{"[[allow.listen]]\naddress = \"0.0.0.0/0\"\nports = [\"0\"]\nprotocols = []", ErrEmptyRule},
		{"[[allow.listen]]\naddress = \"0.0.0.0/0\"\nports = []", ErrEmptyRule},
		{"[[allow.listen]]\naddress = \"0.0.0.0/0\"\nports = [\"0\"]\nfrom = []", ErrEmptyRule},
		{"[[allow.listen]]\naddress = \"0.0.0.0/0\"\nports = [\"0-10\"]", ErrPorts},
		{"[[allow.listen]]\naddress = \"0.0.0.0/0\"\nports = [\"70000\"]", ErrPorts},
		{"[[allow.listen]]\naddress = \"0.0.0.0/33\"\nports = [\"0\"]", ErrCidr},
		{"[[allow.listen]]\naddress = \"example.com\"\nports = [\"0\"]", ErrCidr},
		{"[[allow.listen]]\naddress = \"0.0.0.0/0\"\nports = [\"0\"]\nfrom = [\"lan\"]", ErrCidr},
		{"[[allow.listen]]\nports = [\"0\"]", ErrSyntax},                                    // missing address
		{"[[allow.listen]]\naddress = \"0.0.0.0/0\"", ErrSyntax},                            // missing ports
		{"[[allow.listen]]\naddress = \"0.0.0.0/0\"\nports = [\"0\"]\nport = 1", ErrSyntax}, // unknown key
		{"[[allow.listen]]\naddress = \"0.0.0.0/0\"\nports = [\"0\"]\nprotocols = \"tcp\"", ErrSyntax},
		{"[[allow.listen]]\naddress = [\"0.0.0.0/0\"]\nports = [\"0\"]", ErrSyntax},
		{"[allow.listen]\naddress = \"0.0.0.0/0\"\nports = [\"0\"]", ErrSyntax},
		{"[[allow.udp]]\ncidr = \"224.0.0.251\"\nports = [\"0\"]", ErrPorts}, // "0" is for listening only
		{"[[allow.udp]]\ncidr = \"224.0.0.251\"\nports = []", ErrEmptyRule},
		{"[[allow.udp]]\ncidr = \"mdns.local\"\nports = [\"5353\"]", ErrCidr},
		{"[[allow.udp]]\ncidr = \"Local\"\nports = [\"5353\"]", ErrCidr},
		{"[[allow.udp]]\ncidr = \"local/8\"\nports = [\"5353\"]", ErrCidr},
		{"[[allow.udp]]\ncidr = \"local\"\nports = []", ErrEmptyRule},
		{"[[allow.tailnet]]\ncidr = \"local\"\nports = [\"5353\"]", ErrCidr}, // allow.udp only
		{"[[allow.udp]]\nports = [\"5353\"]", ErrSyntax},
		{"[[allow.udp]]\ncidr = \"224.0.0.251\"", ErrSyntax},
		{"[[allow.udp]]\ncidr = \"224.0.0.251\"\nports = [\"5353\"]\nhosts = []", ErrSyntax},
		{"[limits]\nmax_listeners = -1", ErrSyntax},
		{"[limits]\nmax_udp_sockets = \"8\"", ErrSyntax},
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

// Go only so far: the socket extension's rules.
func TestListenAndUDPRules(t *testing.T) {
	c := mustParse(t, `
		[limits]
		max_listeners = 2

		[[allow.listen]]
		protocols = ["tcp"]
		address = "0.0.0.0/0"
		ports = ["0", "50890"]

		[[allow.listen]]
		protocols = ["tcp", "udp"]
		address = "::/0"
		ports = ["0"]
		from = ["192.0.2.0/24", "2001:db8::/32"]

		[[allow.listen]]
		address = "198.51.100.7"
		ports = ["5000-5009"]

		[[allow.udp]]
		cidr = "224.0.0.251/32"
		ports = ["5353"]

		[[allow.udp]]
		cidr = "ff02::fb"
		ports = ["5353"]
	`)
	if c.Limits.MaxListeners != 2 || c.Limits.MaxUDPSockets != 8 {
		t.Errorf("limits %+v", c.Limits)
	}
	if d := DefaultLimits(); d.MaxListeners != 8 || d.MaxUDPSockets != 8 {
		t.Errorf("defaults %+v", d)
	}

	listen := []struct {
		proto string
		addr  string
		port  uint16
		want  int // matching rules
	}{
		{ProtoTCP, "0.0.0.0", 0, 1},
		{ProtoTCP, "0.0.0.0", 50890, 1},
		{ProtoTCP, "0.0.0.0", 50891, 0},
		{ProtoUDP, "0.0.0.0", 0, 0},    // the IPv4 rule is TCP only
		{ProtoTCP, "::", 0, 1},         // the IPv6 rule
		{ProtoTCP, "::", 50890, 0},     // not on that port
		{ProtoUDP, "::", 0, 1},         // both protocols
		{ProtoTCP, "192.0.2.10", 0, 1}, // a specific address under 0.0.0.0/0
		{ProtoTCP, "::ffff:192.0.2.10", 50890, 1},
		{ProtoTCP, "198.51.100.7", 5005, 1}, // protocols default to both
		{ProtoUDP, "198.51.100.7", 5005, 1},
		{ProtoUDP, "198.51.100.7", 0, 0},    // no "0" in that rule
		{ProtoTCP, "198.51.100.8", 5005, 0}, // 0.0.0.0/0 covers the address, not the port
		{"sctp", "0.0.0.0", 0, 0},
	}
	for _, tc := range listen {
		if got := len(c.ListenRules(tc.proto, netip.MustParseAddr(tc.addr), tc.port)); got != tc.want {
			t.Errorf("listen %s %s:%d: %d rules, want %d", tc.proto, tc.addr, tc.port, got, tc.want)
		}
	}
	// The unspecified address needs a rule for the whole family.
	narrow := mustParse(t, "[[allow.listen]]\naddress = \"0.0.0.0/8\"\nports = [\"0\"]")
	if len(narrow.ListenRules(ProtoTCP, netip.MustParseAddr("0.0.0.0"), 0)) != 0 {
		t.Error("0.0.0.0/8 covered the unspecified address")
	}

	v4 := c.ListenRules(ProtoTCP, netip.MustParseAddr("0.0.0.0"), 0)[0]
	v6 := c.ListenRules(ProtoTCP, netip.MustParseAddr("::"), 0)[0]
	for addr, want := range map[string][2]bool{ // default "local" set, then the explicit from
		"192.168.1.20":       {true, false},
		"10.1.2.3":           {true, false},
		"172.16.0.9":         {true, false},
		"100.101.102.103":    {true, false},
		"169.254.3.4":        {true, false},
		"127.0.0.1":          {true, false},
		"fd7a:115c:a1e0::1":  {true, false},
		"fe80::1%en0":        {true, false},
		"::1":                {true, false},
		"192.0.2.7":          {false, true},
		"::ffff:192.0.2.7":   {false, true},
		"2001:db8::7":        {false, true},
		"198.51.100.7":       {false, false},
		"17.253.144.10":      {false, false},
		"2a00:1450:4001::64": {false, false},
	} {
		a := netip.MustParseAddr(addr)
		if v4.Lets(a) != want[0] || v6.Lets(a) != want[1] {
			t.Errorf("from %s: %v %v, want %v", addr, v4.Lets(a), v6.Lets(a), want)
		}
	}

	for _, tc := range []struct {
		addr string
		port uint16
		want bool
	}{
		{"224.0.0.251", 5353, true},
		{"224.0.0.251", 53, false},
		{"224.0.0.252", 5353, false},
		{"ff02::fb", 5353, true},
		{"ff02::fb%en0", 5353, true},
		{"192.0.2.1", 5353, false},
	} {
		if got := c.UDPAllowed(netip.MustParseAddr(tc.addr), tc.port); got != tc.want {
			t.Errorf("udp %s:%d: %v", tc.addr, tc.port, got)
		}
	}
	if !c.UDPGroupAllowed(netip.MustParseAddr("224.0.0.251")) || c.UDPGroupAllowed(netip.MustParseAddr("239.255.255.250")) {
		t.Error("UDPGroupAllowed")
	}

	summary := c.Summary()
	for _, line := range []string{
		"max_listeners=2 max_udp_sockets=8",
		"allow listen tcp on 0.0.0.0/0 ports 0, 50890 from local addresses",
		"allow listen tcp, udp on ::/0 ports 0 from 192.0.2.0/24, 2001:db8::/32",
		"allow listen tcp, udp on 198.51.100.7/32 ports 5000-5009 from local addresses",
		"allow udp to 224.0.0.251/32 ports 5353",
		"allow udp to ff02::fb/128 ports 5353",
	} {
		if !strings.Contains(summary, line) {
			t.Errorf("summary lacks %q:\n%s", line, summary)
		}
	}
	if strings.Contains(summary, "no allow rules") || !c.HasRules() {
		t.Error("HasRules")
	}

	// Merge carries them.
	base := mustParse(t, "")
	base.Merge(c)
	if len(base.Listen) != 3 || len(base.UDP) != 2 {
		t.Errorf("merge: %d listen, %d udp", len(base.Listen), len(base.UDP))
	}
}

// `cidr = "local"`: the set allow.listen's default `from` lets in.
func TestUDPLocal(t *testing.T) {
	c := mustParse(t, `
		[[allow.udp]]
		cidr = " local "
		ports = ["5353"]
	`)
	if len(c.UDP) != 1 || !c.UDP[0].Local {
		t.Fatalf("rules %+v", c.UDP)
	}
	for _, tc := range []struct {
		addr string
		port uint16
		want bool
	}{
		{"192.168.1.23", 5353, true},
		{"10.0.0.9", 5353, true},
		{"172.16.0.9", 5353, true},
		{"100.101.102.103", 5353, true},
		{"169.254.3.4", 5353, true},
		{"127.0.0.1", 5353, true},
		{"::ffff:192.168.1.23", 5353, true},
		{"fd7a:115c:a1e0::1", 5353, true},
		{"fe80::1%en0", 5353, true},
		{"192.168.1.23", 53, false},
		{"192.0.2.1", 5353, false},
		{"17.253.144.10", 5353, false},
		{"2001:db8::1", 5353, false},
		{"224.0.0.251", 5353, false},
		{"ff02::fb", 5353, false},
		{"0.0.0.0", 5353, false},
	} {
		if got := c.UDPAllowed(netip.MustParseAddr(tc.addr), tc.port); got != tc.want {
			t.Errorf("udp %s:%d: %v", tc.addr, tc.port, got)
		}
	}
	// Unicast only: no group to join.
	if c.UDPGroupAllowed(netip.MustParseAddr("224.0.0.251")) {
		t.Error("UDPGroupAllowed")
	}
	if summary := c.Summary(); !strings.Contains(summary, "allow udp to local addresses ports 5353") {
		t.Errorf("summary:\n%s", summary)
	}
}

func TestIsLocalAddress(t *testing.T) {
	for addr, want := range map[string]bool{
		"10.0.0.1": true, "172.31.255.255": true, "192.168.0.1": true, "100.64.0.1": true,
		"100.127.255.255": true, "169.254.1.1": true, "127.0.0.1": true, "::1": true,
		"fc00::1": true, "fd7a:115c:a1e0::1": true, "fe80::1": true, "::ffff:192.168.0.1": true,
		"100.128.0.1": false, "172.32.0.1": false, "192.0.2.1": false, "8.8.8.8": false,
		"2001:db8::1": false, "224.0.0.251": false, "ff02::fb": false, "0.0.0.0": false,
	} {
		if got := IsLocalAddress(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}
