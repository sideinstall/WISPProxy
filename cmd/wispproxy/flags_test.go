package main

import (
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/sideinstall/WISPProxy/rtc"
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

func TestPairingPreset(t *testing.T) {
	t.Setenv("SIW_SITE", "")
	f, err := parse(t, "--pairing")
	if err != nil {
		t.Fatal(err)
	}
	if f.rtcAddr != ":50891" || f.linkPage != rtc.PagePair || f.site != rtc.DefaultSite || f.rtcState != "" {
		t.Errorf("--pairing: rtc %q, link %q, site %q, state %q", f.rtcAddr, f.linkPage, f.site, f.rtcState)
	}
	// What it leaves room for.
	f, err = parse(t, "--pairing", "--rtc", "192.0.2.10:50892", "--rtc-state", "rtc.json", "--rtc-from", "192.0.2.0/24",
		"--site", "https://example.org/app/", "--link", "settings", "-v")
	if err != nil {
		t.Fatal(err)
	}
	if f.rtcAddr != "192.0.2.10:50892" || f.linkPage != rtc.PageSettings || f.site != "https://example.org/app/" {
		t.Errorf("rtc %q, link %q, site %q", f.rtcAddr, f.linkPage, f.site)
	}
	// And what it doesn't: no WebSocket, no tailnet, no other rules.
	for _, args := range [][]string{
		{"--config", "wispproxy.toml"}, {"--dev"}, {"--listen", ":8790"}, {"--tls-cert", "c.pem", "--tls-key", "k.pem"},
		{"--acme", "wisp.example.com"}, {"--tailnet"}, {"--exit-node", "exit1"}, {"--lan"}, {"--tls-listen", ":8443"},
	} {
		_, err := parse(t, append([]string{"--pairing"}, args...)...)
		if err == nil || !strings.Contains(err.Error(), "--pairing") && !strings.Contains(err.Error(), "not in this build") {
			t.Errorf("--pairing %v: %v", args, err)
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
		{[]string{"--pairing"}, rtc.PagePair},
		{[]string{"--pairing", "--link", "settings"}, rtc.PageSettings},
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
	f, err := parse(t, "--pairing", "--site", "https://example.com/")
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
