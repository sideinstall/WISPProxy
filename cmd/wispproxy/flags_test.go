package main

import (
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/sideinstall/WISPProxy/rtc"
	"github.com/sideinstall/WISPProxy/server"
)

// parse parses and checks a command line as main does.
func parse(t *testing.T, args ...string) (*flags, error) {
	t.Helper()
	f, err := parseArgs(args, flag.ContinueOnError)
	if err != nil {
		return nil, err
	}
	return f, checkFlags(f)
}

// The three settings and their defaults: serving only the WebRTC entry
// (also bare), sign for the LAN with a link that changes on every start.
func TestModes(t *testing.T) {
	t.Setenv("SIW_SITE", "")
	for _, tc := range []struct {
		args            []string
		out, in         string
		fixed, onDevice bool
		page            rtc.Page
	}{
		{nil, server.OutboundSign, server.InboundLAN, false, false, rtc.PageSettings},
		{[]string{"--out", "pair"}, server.OutboundPair, server.InboundLAN, false, false, rtc.PagePair},
		{[]string{"--out", "full"}, server.OutboundFull, server.InboundLAN, false, false, rtc.PageSettings},
		{[]string{"--allow-all"}, server.OutboundFull, server.InboundLAN, false, false, rtc.PageSettings},
		{[]string{"--allow-all", "--out", "full", "--in", "self"}, server.OutboundFull, server.InboundSelf, true, true, rtc.PageSettings},
		{[]string{"--in", "self"}, server.OutboundSign, server.InboundSelf, true, true, rtc.PageSettings},
		{[]string{"--in", "self", "--ice", "random"}, server.OutboundSign, server.InboundSelf, false, true, rtc.PageSettings},
		{[]string{"--in", "lan", "--ice", "fixed"}, server.OutboundSign, server.InboundLAN, true, false, rtc.PageSettings},
		{[]string{"--in", "192.0.2.0/24"}, server.OutboundSign, server.InboundCustom, false, false, rtc.PageSettings},
		{[]string{"--in", "self,lan"}, server.OutboundSign, server.InboundCustom, false, false, rtc.PageSettings},
		{[]string{"--rtc-state", "rtc.json"}, server.OutboundSign, server.InboundLAN, true, false, rtc.PageSettings},
		{[]string{"--out", "pair", "--in", "self"}, server.OutboundPair, server.InboundSelf, true, true, rtc.PagePair},
	} {
		f, err := parse(t, tc.args...)
		if err != nil {
			t.Errorf("%v: %v", tc.args, err)
			continue
		}
		if !f.rtcOnly || f.rtcAddr != pairingRTC || f.outbound != tc.out || f.inbound.label() != tc.in ||
			f.fixedICE != tc.fixed || f.onDevice != tc.onDevice || f.linkPage != tc.page ||
			f.pairing != (tc.out == server.OutboundPair) || f.site != rtc.DefaultSite {
			t.Errorf("%v: rtc %q out %q in %q fixed %v on-device %v page %q", tc.args, f.rtcAddr, f.outbound,
				f.inbound.label(), f.fixedICE, f.onDevice, f.linkPage)
		}
	}

	// Serving more than the WebRTC entry: rules from --config or --out only.
	f, err := parse(t, "--listen", "127.0.0.1:8790", "--config", "c.toml")
	if err != nil || f.rtcOnly || f.rtcAddr != "" || f.outbound != server.OutboundCustom {
		t.Errorf("--listen --config: %+v %v", f, err)
	}
	f, err = parse(t, "--listen", "127.0.0.1:8790")
	if err != nil || f.outbound != server.OutboundCustom {
		t.Errorf("--listen: %+v %v", f, err)
	}
	f, err = parse(t, "--listen", "127.0.0.1:8790", "--out", "sign", "--rtc", ":8791")
	if err != nil || f.rtcOnly || f.outbound != server.OutboundSign || f.rtcAddr != ":8791" {
		t.Errorf("--listen --out sign: %+v %v", f, err)
	}
	f, err = parse(t, "--config", "c.toml")
	if err != nil || !f.rtcOnly || f.outbound != server.OutboundCustom {
		t.Errorf("--config alone: %+v %v", f, err)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--out", "sign", "--config", "c.toml"}, "--config"},
		{[]string{"--out", "pair", "--dev"}, "--dev"},
		{[]string{"--out", "everything"}, "--out"},
		{[]string{"--allow-all", "--out", "sign"}, "--allow-all"},
		{[]string{"--allow-all", "--config", "c.toml"}, "--allow-all"},
		{[]string{"--allow-all", "--dev"}, "--allow-all"},
		{[]string{"--in", "neighbours"}, "--in"},
		{[]string{"--ice", "sometimes"}, "--ice"},
		{[]string{"--ice", "random", "--rtc-state", "rtc.json"}, "--ice"},
		{[]string{"--ice", "random", "--rtc-rotate"}, "--ice"},
	} {
		if _, err := parse(t, tc.args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v", tc.args, err)
		}
	}
}

func TestLinkPage(t *testing.T) {
	t.Setenv("SIW_SITE", "")
	for _, tc := range []struct {
		args []string
		want rtc.Page
	}{
		{[]string{"--rtc", ":8791"}, rtc.PageSettings},
		{[]string{"--rtc", ":8791", "--link", "pair"}, rtc.PagePair},
		{[]string{"--rtc", ":8791", "--link", "settings"}, rtc.PageSettings},
		{[]string{"--out", "pair"}, rtc.PagePair},
		{[]string{"--out", "pair", "--link", "settings"}, rtc.PageSettings},
		{[]string{"--in", "self"}, rtc.PageSettings},
		{[]string{"--in", "self", "--link", "pair"}, rtc.PagePair},
	} {
		f, err := parse(t, tc.args...)
		if err != nil || f.linkPage != tc.want {
			t.Errorf("%v: %v %v", tc.args, f, err)
		}
	}
	if _, err := parse(t, "--rtc", ":8791", "--link", "devices"); err == nil || !strings.Contains(err.Error(), "--link") {
		t.Errorf("--link devices: %v", err)
	}
}

func TestFlagChecks(t *testing.T) {
	for _, args := range [][]string{
		{"--tls-cert", "c.pem"},
		{"--tls-cert", "c.pem", "--tls-key", "k.pem", "--acme", "wisp.example.com"},
		{"--tls-listen=", "--acme", "wisp.example.com"},
		{"--exit-node", "exit1"},
	} {
		if _, err := parse(t, args...); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
	if _, err := parseArgs([]string{"--rtc", ":8791", "extra"}, flag.ContinueOnError); err == nil {
		t.Error("an extra argument")
	}
	fs := newFlagSet(&flags{}, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse([]string{"--no-such-flag"}); err == nil {
		t.Error("an unknown flag")
	}
}

func TestDefaultSite(t *testing.T) {
	t.Setenv("SIW_SITE", "")
	if got := defaultSite(); got != rtc.DefaultSite && !strings.HasPrefix(got, "https://") {
		t.Errorf("default %q", got)
	}
	// A site's install.sh says where it is; a dev server may be http.
	t.Setenv("SIW_SITE", " https://example.org/app/index.html?x=1#/settings ")
	if got := defaultSite(); got != "https://example.org/app/" {
		t.Errorf("$SIW_SITE: %q", got)
	}
	t.Setenv("SIW_SITE", "http://localhost:5173")
	if got := defaultSite(); got != "http://localhost:5173/" {
		t.Errorf("$SIW_SITE: %q", got)
	}
	// Junk is ignored.
	t.Setenv("SIW_SITE", "javascript:alert(1)")
	if got := defaultSite(); got == "javascript:alert(1)" {
		t.Errorf("$SIW_SITE: %q", got)
	}
	// --site wins.
	f, err := parse(t, "--out", "pair", "--site", "https://example.com/")
	if err != nil || f.site != "https://example.com/" {
		t.Errorf("--site: %v %v", f, err)
	}
}

// Ported from the pairing helper's src/site.rs tests.
func TestSiteOf(t *testing.T) {
	for _, tc := range []struct {
		url       string
		allowHTTP bool
		want      string
	}{
		{"https://sideinstall.com", false, "https://sideinstall.com/"},
		{"https://sideinstall.com/#/devices?pair", false, "https://sideinstall.com/"},
		{"https://example.org/app/index.html?x=1", false, "https://example.org/app/"},
		{"https://example.org:8443/app/", false, "https://example.org:8443/app/"},
		{"http://localhost:5173/", false, ""},
		{"http://localhost:5173/", true, "http://localhost:5173/"},
		{"javascript:alert(1)", true, ""},
		{"https://user@evil/", false, ""},
		{"https:///path", false, ""},
		{"", true, ""},
	} {
		got, ok := siteOf(tc.url, tc.allowHTTP)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("siteOf(%q, %v) = %q, %v; want %q", tc.url, tc.allowHTTP, got, ok, tc.want)
		}
	}
}

func TestFromZoneIdentifier(t *testing.T) {
	zone := "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://sideinstall.com/\r\n" +
		"HostUrl=https://github.com/sideinstall/WISPProxy/releases/download/v0.2.0/wispproxy-lite-windows-x86_64.exe\r\n"
	if got, ok := fromZoneIdentifier(zone); !ok || got != "https://sideinstall.com/" {
		t.Errorf("%q %v", got, ok)
	}
	// From the release page itself: not a site.
	for _, text := range []string{
		"[ZoneTransfer]\nZoneId=3\nReferrerUrl=https://github.com/sideinstall/WISPProxy/releases\n",
		"[ZoneTransfer]\nZoneId=3\nReferrerUrl=https://objects.githubusercontent.com/x\n",
		"[ZoneTransfer]\nZoneId=3\nReferrerUrl=http://example.org/\n",
		"[ZoneTransfer]\nZoneId=3\n",
	} {
		if got, ok := fromZoneIdentifier(text); ok {
			t.Errorf("%q: %q", text, got)
		}
	}
}

// --wg-key turns the WireGuard loop on; --wg-peer and --wg-listen need it.
func TestWGFlags(t *testing.T) {
	const (
		key  = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
		pub  = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=" // key's own
		peer = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
	)
	f, err := parse(t)
	if err != nil || f.wgKey != "" || f.wgListen != defaultWGListen {
		t.Errorf("bare: %v %q %q", err, f.wgKey, f.wgListen)
	}
	f, err = parse(t, "--in", "self", "--wg-key", key)
	if err != nil || f.wgPrivate.String() != key || f.wgPeerKey != nil || !f.rtcOnly {
		t.Errorf("--wg-key: %v %+v", err, f)
	}
	f, err = parse(t, "--wg-key", key, "--wg-peer", peer, "--wg-listen", ":51820")
	if err != nil || f.wgPeerKey == nil || f.wgPeerKey.String() != peer || f.wgListen != ":51820" {
		t.Errorf("--wg-peer: %v %+v", err, f)
	}
	for _, args := range [][]string{
		{"--wg-peer", peer},
		{"--wg-listen", ":51820"},
		{"--wg-key", "nope"},
		{"--wg-key", key, "--wg-peer", "nope"},
		{"--wg-key", key, "--wg-peer", pub},
	} {
		if _, err := parse(t, args...); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}
