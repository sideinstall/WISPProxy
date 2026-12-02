//go:build !no_pairing_template

package main

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/rtc"
)

// --out pair's config is the pairing template alone: listeners and mDNS on
// the LAN, nothing to connect to, no page origins.
func TestPairingConfig(t *testing.T) {
	cfg, err := loadConfig(&flags{outbound: "pair"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Templates) != 1 || cfg.Templates[0] != "pairing" || len(cfg.AllowedOrigins) != 0 ||
		len(cfg.Tailnet) != 0 || len(cfg.Internet) != 0 || cfg.Limits != config.DefaultLimits() {
		t.Errorf("config %+v", cfg)
	}
	if len(cfg.ListenRules(config.ProtoTCP, netip.MustParseAddr("0.0.0.0"), 50890)) == 0 ||
		!cfg.UDPAllowed(netip.MustParseAddr("224.0.0.251"), 5353) ||
		!cfg.UDPAllowed(netip.MustParseAddr("192.168.1.23"), 5353) ||
		cfg.UDPAllowed(netip.MustParseAddr("17.253.144.10"), 5353) {
		t.Errorf("summary:\n%s", cfg.Summary())
	}
}

func TestPairingText(t *testing.T) {
	st, err := rtc.NewState()
	if err != nil {
		t.Fatal(err)
	}
	link := rtc.Link(rtc.DefaultSite, rtc.PagePair, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:50891")}, st)
	var b bytes.Buffer
	printLinkSteps(&b, link, true, false, true, true)
	text := b.String()
	for _, want := range []string{
		"Scan this QR code with the iPhone's camera",
		"Settings › Privacy & Security › Developer Mode",
		"Type the code the page shows",
		"each start makes a new QR code",
		"If the page shows a line starting with siw-answer, paste it here and press Enter.",
		"\n" + link + "\n",
		"█",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b[") {
		t.Error("colors on a buffer")
	}
	b.Reset()
	printLinkSteps(&b, link, true, true, true, true)
	if !strings.Contains(b.String(), "addresses changed") || strings.Contains(b.String(), "Type the code") {
		t.Errorf("again:\n%s", b.String())
	}
	// Standard input not a terminal or a pipe: nothing to paste into.
	b.Reset()
	printLinkSteps(&b, link, true, false, true, false)
	if strings.Contains(b.String(), "siw-answer") {
		t.Errorf("no answers, but:\n%s", b.String())
	}
}

// --out sign's steps: the page takes this computer as its connection, then
// pairs through it and installs.
func TestSignText(t *testing.T) {
	st, err := rtc.NewState()
	if err != nil {
		t.Fatal(err)
	}
	link := rtc.Link(rtc.DefaultSite, rtc.PageSettings, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:50891")}, st)
	var b bytes.Buffer
	printLinkSteps(&b, link, false, false, false, false)
	text := b.String()
	for _, want := range []string{"install apps", "as its", "Wireless Pair › Direct", "keeps working across restarts"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
}
